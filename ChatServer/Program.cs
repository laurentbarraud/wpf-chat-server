/// <file>Program.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using ChatProtocol.Net;
using ChatProtocol.Net.IO;
using ChatServer.Helpers;
using System;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ChatServer
{
    public class Program
    {
        // Internal properties

        // Holds the current connected client handlers
        internal static List<ServerConnectionHandler> Users = new List<ServerConnectionHandler>();

        // Private members

        // Cancellation token source used to stop the accept loop and shutdown accepting new clients
        private static CancellationTokenSource _acceptCts = new CancellationTokenSource();

        // Flag indicating whether we are currently accepting new clients.
        private static bool AcceptingClients = true;

        // Port currently used by the listener
        private static int _currentPort;

        // True when the server shutdown was initiated by Ctrl+C
        private static bool _exitByCtrlC;

        /// <summary>
        /// Holds the current user input being typed in the non-blocking loop.
        /// This buffer is updated on each key press until the user submits the command.
        /// </summary>
        private static readonly StringBuilder _inputBuffer = new StringBuilder();

        // TCP listener that accepts incoming client connections
        private static TcpListener? Listener;

        // Maximum number of clients allowed to connect simultaneously.
        // Only affects new connections; existing clients are not kicked when the limit is lowered.
        private static int MaxClients = 30;

        // Maps each connected user's UID to a per-connection SemaphoreSlim
        // used to serialize async writes to that user's NetworkStream.
        // A semaphore is created for each user when they connect and removed when they disconnect.
        // This ensures only one async send runs at a time per client, preventing
        // interleaved writes that would corrupt length-prefixed framing.
        private static readonly ConcurrentDictionary<Guid, SemaphoreSlim> _sendSemaphores =
            new ConcurrentDictionary<Guid, SemaphoreSlim>();

        /// <summary>
        /// Entry point — server accept loop with handshake and command console.
        /// </summary>
        public static async Task Main(string[] args)
        {
            // Detects the OS UI language (two-letter ISO code).
            string osLanguage = CultureInfo.CurrentCulture.TwoLetterISOLanguageName.ToLowerInvariant();

            string appLanguage;

            switch (osLanguage)
            {
                case "fr":
                    appLanguage = "fr";
                    break;

                case "es":
                    appLanguage = "es";
                    break;

                default:
                    // Default language if nothing matches
                    appLanguage = "en";
                    break;
            }

            LocalizationManager.Initialize(appLanguage);

            // Ensures console supports UTF-8 output.
            Console.OutputEncoding = Encoding.UTF8;

            // Cancellation token for accept loop and background tasks.
            _acceptCts = new CancellationTokenSource();
            CancellationToken token = _acceptCts.Token;

            // Graceful Ctrl+C shutdown.
            Console.CancelKeyPress += (s, e) =>
            {
                e.Cancel = true;
                _exitByCtrlC = true;
                Listener?.Stop();
                _acceptCts.Cancel();
            };

            // Graceful shutdown on process exit using AppDomain.ProcessExit event because
            // it's triggered even when the process is killed by Task Manager or other means.
            AppDomain.CurrentDomain.ProcessExit += (s, e) =>
            {
                if (!_exitByCtrlC)
                {
                    Listener?.Stop();
                    _acceptCts.Cancel();
                }
            };

            // Display banner and prompt for port.
            DisplayBanner();
            _currentPort = GetPortFromUser();

            try
            {
                // Initializes the Users list to ensure it's empty at startup.
                Users = new List<ServerConnectionHandler>();

                CreateAndStartListener(_currentPort);

                Console.WriteLine(string.Format(LocalizationManager.GetString("ServerStartedOnPort"), _currentPort));
                Console.WriteLine(LocalizationManager.GetString("EnterCommandsBelow"));
                Console.Write("> ");

                // Starts the async accept loop in the background with fire-and-forget,
                // so it doesn't block the main thread.
                _ = RunAcceptLoopAsync(_acceptCts.Token);

                // Runs the console command loop on the main thread.
                // This loop uses a non-blocking reader to keep it responsive.
                RunCommandLoop(_acceptCts.Token);

                // Once the command loop exits, performs cleanup.
                // A fresh cancellation token is used so shutdown is not cancelled prematurely.
                using var shutdownCts = new CancellationTokenSource();

                await ShutdownAsync(shutdownCts.Token).ConfigureAwait(false);
            }

            catch (Exception ex)
            {
                Console.WriteLine(string.Format(LocalizationManager.GetString("ServerStartFailed"),
                        _currentPort, ex.Message));

                Environment.Exit(1);
            }
        }

        /// <summary>
        /// Broadcasts a DisconnectNotify to all remaining clients.
        /// </summary>
        /// <param name="cancellationToken">Cancellation token for async operations.</param>
        /// <param name="disconnectedUserId">The UID of the user who disconnected.</param>
        /// <param name="username">The username of the user who disconnected.</param>
        public static async Task BroadcastDisconnectNotify(Guid disconnectedUserId, string username,
            CancellationToken cancellationToken)
        {
            if (string.IsNullOrWhiteSpace(username))
            {
                username = "(unknown)";
            }

            List<ServerConnectionHandler> snapshotUsers;

            lock (Users)
            {
                snapshotUsers = Users.ToList();
            }

            var lstTasks = new List<Task>();

            foreach (var usr in snapshotUsers)
            {
                // Skips users not connected
                if (!usr.ClientSocket.Connected || usr.UID == disconnectedUserId)
                {
                    continue;
                }

                var disconnectNotifyPacket = new PacketBuilder();
                disconnectNotifyPacket.WriteOpCode((byte)PacketOpCode.DisconnectNotify);
                disconnectNotifyPacket.WriteUid(disconnectedUserId);
                disconnectNotifyPacket.WriteString(username);

                byte[] disconnectNotifyPacketBytes = disconnectNotifyPacket.GetPacketBytes();

                var sendTask = Task.Run(async () =>
                {
                    try
                    {
                        await SendFramedAsync(usr, disconnectNotifyPacketBytes, cancellationToken)
                            .ConfigureAwait(false);

                        ServerLogger.LogLocalized("DisconnectNotifySuccess",
                            ServerLogLevel.Debug, usr.Username);
                    }
                    catch
                    {
                    }
                
                }, cancellationToken);

                lstTasks.Add(sendTask);
            }

            try
            {
                await Task.WhenAll(lstTasks).ConfigureAwait(false);
            }
            
            catch (OperationCanceledException)
            { }

            ServerLogger.LogLocalized("UserDisconnected", ServerLogLevel.Info, username);
        }

        /// <summary>
        /// Builds and sends a framed ForceDisconnectClient packet to every connected client.  
        /// • Packet structure: [4-byte length][1-byte opcode][16-byte target UID]  
        /// • Forces each client to call its Disconnect sequence upon decoding  
        /// </summary>
        public static async Task BroadcastForceDisconnect(CancellationToken cancellationToken)
        {
            // Takes a snapshot to avoid collection-modified issues while iterating
            var connectedUsers = Users.Where(usr => usr.ClientSocket.Connected).ToList();

            var lstTasks = new List<Task>(connectedUsers.Count);

            foreach (var user in connectedUsers)
            {
                var forceDisconnectPacket = new PacketBuilder();
                forceDisconnectPacket.WriteOpCode((byte)PacketOpCode.ForceDisconnectClient);
                forceDisconnectPacket.WriteUid(user.UID);

                byte[] forceDisconnectPacketBytes = forceDisconnectPacket.GetPacketBytes();

                // Shows what the builder returned before sending
                ServerLogger.Log($"BUILDER_RETURNS_LEN={forceDisconnectPacketBytes.Length} PREFIX={BitConverter.ToString(forceDisconnectPacketBytes.Take(Math.Min(24, forceDisconnectPacketBytes.Length)).ToArray())}", ServerLogLevel.Debug);

                // Per-listener send task
                var sendTask = Task.Run(async () =>
                {
                    try
                    {
                        await SendFramedAsync(user, forceDisconnectPacketBytes, cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception ex)
                    {
                        ServerLogger.LogLocalized("BroadcastForceDisconnectFailed",
                            ServerLogLevel.Warn, user.Username, ex.Message);
                    }
                }, cancellationToken);

                lstTasks.Add(sendTask);
            }

            try
            {
                // Awaits completion of all scheduled tasks
                await Task.WhenAll(lstTasks).ConfigureAwait(false);
            }
            
            catch (OperationCanceledException)
            {
            }

            ServerLogger.LogLocalized("BroadcastForceDisconnectSuccess",
                ServerLogLevel.Debug, Users.Count.ToString());
        }

        /// <summary>
        /// Broadcasts a PublicKeyResponse packet to all connected clients.
        /// </summary>
        /// <param name="originUid">The UID of the user whose public key is being broadcasted.</param>
        /// <param name="publicKey">The public key bytes to broadcast.</param>
        /// <param name="cancellationToken">The cancellation token for async operations.</param>
        /// <returns></returns>
        public static async Task BroadcastNewPublicKeyAsync(Guid originUid, byte[] publicKey, CancellationToken cancellationToken)
        {
            var snapshotUsers = Users.ToList();

            var lstTasks = new List<Task>(snapshotUsers.Count);

            foreach (var targetUser in snapshotUsers)
            {
                if (!targetUser.ClientSocket.Connected)
                {
                    continue;
                }

                var publicKeyPacket = new PacketBuilder();
                publicKeyPacket.WriteOpCode((byte)PacketOpCode.PublicKeyResponse);
                publicKeyPacket.WriteUid(originUid);
                publicKeyPacket.WriteBytesWithLength(publicKey);
                publicKeyPacket.WriteUid(targetUser.UID);

                byte[] publicKeyPacketBytes = publicKeyPacket.GetPacketBytes();

                var sendTask = Task.Run(async () =>
                {
                    try
                    {
                        await SendFramedAsync(targetUser, publicKeyPacketBytes, cancellationToken).ConfigureAwait(false);
                        ServerLogger.LogLocalized("PublicKeyRelaySuccess", ServerLogLevel.Debug, targetUser.Username);
                    }
                    catch (Exception ex)
                    {
                        ServerLogger.LogLocalized("PublicKeyRelayFailed", ServerLogLevel.Warn, targetUser.Username, ex.Message);
                    }
                }, cancellationToken);

                lstTasks.Add(sendTask);
            }

            try
            {
                await Task.WhenAll(lstTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            { }
        }

        /// <summary>
        /// Broadcasts a plain text message to all connected clients.
        /// </summary>
        /// <param name="messageText"></param>
        /// <param name="senderUid"></param>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        public static async Task BroadcastPlainMessage(string messageText, Guid senderUid, CancellationToken cancellationToken)
        {
            var snapshotUsers = Users.ToList();
            var lstTasks = new List<Task>(snapshotUsers.Count);

            foreach (var target in snapshotUsers)
            {
                if (!target.ClientSocket.Connected)
                {
                    continue;
                }

                var plainMessagePacket = new PacketBuilder();
                plainMessagePacket.WriteOpCode((byte)PacketOpCode.PlainMessage);
                plainMessagePacket.WriteUid(senderUid);
                plainMessagePacket.WriteUid(target.UID);
                plainMessagePacket.WriteString(messageText);

                byte[] plainMessagePacketBytes = plainMessagePacket.GetPacketBytes();

                ServerLogger.Log($"BUILDER_RETURNS_LEN={plainMessagePacketBytes.Length} PREFIX={BitConverter.ToString(plainMessagePacketBytes.Take(Math.Min(24, plainMessagePacketBytes.Length)).ToArray())}", ServerLogLevel.Debug);

                var sendTask = Task.Run(async () =>
                {
                    try
                    {
                        await SendFramedAsync(target, plainMessagePacketBytes, cancellationToken).ConfigureAwait(false);
                        ServerLogger.LogLocalized("MessageRelaySuccess", ServerLogLevel.Debug, target.Username);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                    catch (Exception ex)
                    {
                        ServerLogger.LogLocalized("MessageRelayFailed", ServerLogLevel.Warn, target.Username, ex.Message);
                    }
                }, cancellationToken);

                lstTasks.Add(sendTask);
            }

            try
            {
                await Task.WhenAll(lstTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }

        /// <summary>
        /// Broadcasts the full roster of connected users to every client.
        /// </summary>
        public static async Task BroadcastRosterAsync(CancellationToken cancellationToken = default)
        {
            var snapshotUsers = Users.ToList();

            var rosterBroadcastPacket = new PacketBuilder();
            rosterBroadcastPacket.WriteOpCode((byte)PacketOpCode.RosterBroadcast);
            rosterBroadcastPacket.WriteInt32NetworkOrder(snapshotUsers.Count);

            foreach (var target in snapshotUsers)
            {
                rosterBroadcastPacket.WriteUid(target.UID);
                rosterBroadcastPacket.WriteString(target.Username);
                byte[] publicKeyInBytes = target.PublicKeyDer ?? Array.Empty<byte>();
                rosterBroadcastPacket.WriteBytesWithLength(publicKeyInBytes);
            }

            byte[] rosterBroadcastPacketBytes = rosterBroadcastPacket.GetPacketBytes();

            ServerLogger.Log($"BUILDER_RETURNS_LEN={rosterBroadcastPacketBytes.Length} PREFIX={BitConverter.ToString(rosterBroadcastPacketBytes.Take(Math.Min(24, rosterBroadcastPacketBytes.Length)).ToArray())}", ServerLogLevel.Debug);

            var lstTasks = new List<Task>(snapshotUsers.Count);
            
            foreach (var recipient in snapshotUsers)
            {
                var task = Task.Run(async () =>
                {
                    try
                    {
                        if (recipient.ClientSocket == null || !recipient.ClientSocket.Connected)
                        {
                            ServerLogger.LogLocalized("RosterSendSkippedNotConnected", ServerLogLevel.Debug, recipient.Username);
                            return;
                        }

                        await SendFramedAsync(recipient, rosterBroadcastPacketBytes, cancellationToken).ConfigureAwait(false);
                        ServerLogger.LogLocalized("RosterSendSuccess", ServerLogLevel.Debug, recipient.Username);
                    }
                    
                    catch (OperationCanceledException)
                    {
                    }
                    
                    catch (Exception ex)
                    {
                        ServerLogger.LogLocalized("RosterSendFailed", ServerLogLevel.Error, recipient.Username, ex.Message);
                    }
                }, cancellationToken);

                lstTasks.Add(task);
            }

            try
            {
                await Task.WhenAll(lstTasks).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {

            }
        }

        /// <summary>
        /// Produces a compact UID representation: xxxx-xxxx-xxxx-xxxx (first 4 blocks).
        /// </summary>
        /// <param name="uid">The full GUID to compact.</param>
        private static string CompactUid(Guid uid)
        {
            string fullUid = uid.ToString();
            string[] partsOfUid = fullUid.Split('-');

            if (partsOfUid.Length >= 4)
            {
                // Returns the first 4 blocks of the GUID, joined by hyphens.
                return string.Join('-', partsOfUid.Take(4));
            }

            // If the GUID format is unexpected, return the full string as a fallback.
            return fullUid;
        }

        /// <summary>
        /// Creates and starts the TCP listener on the current port.
        /// </summary>
        private static void CreateAndStartListener(int port)
        {
            Listener?.Stop();

            // Creates a new listener bound to localhost and the specified port.
            Listener = new TcpListener(IPAddress.Parse("127.0.0.1"), port);
            Listener.Start();
            AcceptingClients = true;
        }

        static void DisplayBanner()
        {
            Console.WriteLine("╔═══════════════════════════════════╗");
            Console.WriteLine("║         Chat Server 1.1.1         ║");
            Console.WriteLine("╚═══════════════════════════════════╝");
            Console.WriteLine(LocalizationManager.GetString("BannerLine1"));
            Console.WriteLine(LocalizationManager.GetString("BannerLine2"));
        }

        /// <summary>
        /// Prompts the user for a server port and validates the input.
        /// Falls back to a default port if the user provides no input.
        /// Uses a non-blocking input with a dedicated prompt.
        /// </summary>
        static int GetPortFromUser()
        {
            int defaultPort = 7123;
            int chosenPort = defaultPort;

            Console.WriteLine(LocalizationManager.GetString("PortPrompt"));

            // Prompt for the port number.
            Console.Write(LocalizationManager.GetString("PortNumberPrompt"));

            string userInput = "";
            DateTime start = DateTime.UtcNow;

            // Timeout loop
            while ((DateTime.UtcNow - start).TotalSeconds < 7)
            {
                if (Console.KeyAvailable)
                {
                    userInput = ReadLineNonBlocking();
                    Console.WriteLine();
                    break;
                }

                Thread.Sleep(10);
            }

            // Timeout reached: uses default port
            if (string.IsNullOrWhiteSpace(userInput))
            {
                Console.WriteLine();
                return defaultPort;
            }

            // User typed a port number
            if (int.TryParse(userInput, out int inputPort) && inputPort >= 1000 && inputPort <= 65535)
            {
                chosenPort = inputPort;
            }
            
            else
            {
                Console.WriteLine(LocalizationManager.GetString("InvalidPortPrompt"));
                Console.Write(">");
                userInput = ReadLineNonBlocking();
                Console.WriteLine();

                if (userInput == null)
                {
                    userInput = "";
                }

                userInput = userInput.Trim().ToLowerInvariant();

                if (userInput == "y" || userInput == "s" || userInput == "o")
                {
                    chosenPort = defaultPort;
                }
                else
                {
                    Console.WriteLine(LocalizationManager.GetString("Exiting"));
                    Environment.Exit(0);
                }
            }

            return chosenPort;
        }

        /// <summary>
        /// Command dispatcher for server console commands.
        /// </summary>
        private static void HandleCommand(string command, string argument)
        {
            switch (command)
            {
                // Kicks a user
                case "echar":
                case "eject":
                case "ejecter":
                case "éjecter":
                case "expulsar":
                case "expulser":
                case "kick":
                case "virer":
                    // Fire-and-forget: the command loop must remain synchronous.
                    // Kick is safe to run asynchronously because it only closes the user's socket.
                    _ = HandleKickCommandAsync(command, argument);
                    break;

                // Limits max number of connected users
                case "limit":
                case "limita":
                case "limite":
                case "max":
                case "máximo":
                case "maximo":
                case "maximum":
                    HandleLimitCommand(argument);
                    break;

                // Starts accepting new clients
                case "accept":
                case "accepter":
                case "aceptar":
                case "démarrer":
                case "demarrer":
                case "start":
                case "startaccept":
                    HandleStartAcceptingCommand();
                    break;

                // Stops accepting new clients
                case "block":
                case "bloquer":
                case "complet":
                case "full":
                case "pausar":
                case "pause":
                case "stop":
                case "stopaccept":
                    HandleStopAcceptingCommand();
                    break;

                // Shuts down the server
                case "apagar":
                case "arreter":
                case "arrêter":
                case "cerrar":
                case "close":
                case "exit":
                case "fermer":
                case "fin":
                case "q":
                case "quit":
                case "quitter":
                case "shutdown":
                case "terminer":
                    HandleShutdownCommand();
                    return; // Exits the command loop thread.

                // Lists connected users
                case "clients":
                case "connected":
                case "ls":
                case "list":
                case "lista":
                case "liste":
                case "users":
                case "userlist":
                case "usuarios":
                case "utilisateurs":
                    HandleListCommand();
                    break;

                // Help panel
                case "?":
                case "help":
                case "aide":
                case "ayuda":
                    PrintHelpPanel();
                    break;

                default:
                    Console.WriteLine(LocalizationManager.GetString("UnknownCommand"));
                    break;
            }
        }

        /// <summary>
        /// Handles kick commands. Supports username (case-insensitive) and UID.
        /// If multiple users share the same username, asks to use UID.
        /// </summary>
        private static async Task HandleKickCommandAsync(string command, string argument)
        {
            if (string.IsNullOrWhiteSpace(argument))
            {
                Console.WriteLine(LocalizationManager.GetString("KickUsage"));
                return;
            }

            argument = argument.Trim();

            // Tries parse as GUID first.
            if (Guid.TryParse(argument, out Guid parsedUid))
            {
                ServerConnectionHandler? targetByUid;

                // lock the Users list to safely search for the user by UID
                lock (Users)
                {
                    targetByUid = Users.FirstOrDefault(user => user.UID == parsedUid);
                }

                if (targetByUid == null)
                {
                    Console.WriteLine(LocalizationManager.GetString("NoUserFoundWithThisUid"));
                    return;
                }

                // Closes the connection from the server side.
                targetByUid.ForceCloseFromServer();
                return;
            }

            // Otherwise, treats as username (case-insensitive).
            List<ServerConnectionHandler> userMatchesList;

            lock (Users)
            {
                // Finds all users with the matching username (case-insensitive).
                userMatchesList = Users
                    .Where(user => string.Equals(user.Username, argument, StringComparison.OrdinalIgnoreCase))
                    .ToList();
            }

            if (userMatchesList.Count == 0)
            {
                Console.WriteLine(LocalizationManager.GetString("NoUserFoundWithUsername"));
                ServerLogger.LogLocalized("KickByUsernameFailed", ServerLogLevel.Warn, argument);
                return;
            }

            if (userMatchesList.Count > 1)
            {
                Console.WriteLine(LocalizationManager.GetString("UsernameAmbiguousUseUid"));
                ServerLogger.LogLocalized("KickAmbiguousUsername", ServerLogLevel.Warn, argument);
                return;
            }

            var targetUser = userMatchesList[0];
            targetUser.ForceCloseFromServer();

            // Waits briefly to ensure the disconnect packet is sent before returning.
            await Task.CompletedTask;
        }

        /// <summary>
        /// Handles limit/max commands. Changes MaxClients for future connections only.
        /// Existing clients are not disconnected.
        /// </summary>
        /// <param name="arg">The new limit value as a string. 
        /// If empty, prints the current limit.</param>
        private static void HandleLimitCommand(string arg)
        {
            if (string.IsNullOrWhiteSpace(arg))
            {
                Console.WriteLine(string.Format(LocalizationManager.GetString("CurrentLimit"), MaxClients));
                return;
            }

            if (!int.TryParse(arg.Trim(), out int newLimit) || newLimit <= 0)
            {
                Console.WriteLine(LocalizationManager.GetString("InvalidLimitValue"));
                return;
            }

            MaxClients = newLimit;
            Console.WriteLine(string.Format(LocalizationManager.GetString("MaxClientsLimitSet"), MaxClients));
        }

        /// <summary>
        /// Handles list/lst/users command: prints connected users in compact format.
        /// UID: xxxx-xxxx-xxxx-xxxx | username: X | IP: A.B.C.D:Port | On since: 01h 02m 30s
        /// </summary>
        private static void HandleListCommand()
        {
            List<ServerConnectionHandler> usersSnapshot;

            lock (Users)
            {
                usersSnapshot = Users.ToList();
            }

            if (usersSnapshot.Count == 0)
            {
                Console.WriteLine(LocalizationManager.GetString("NoUsersConnected"));
                return;
            }

            foreach (var usr in usersSnapshot)
            {
                string userUidCompact = CompactUid(usr.UID);
                string username = string.IsNullOrWhiteSpace(usr.Username) ? "(unknown)" : usr.Username;

                string userIpAddress = "(unknown)";

                try
                {
                    if (usr.ClientSocket?.Client?.RemoteEndPoint is IPEndPoint endPoint)
                    {
                        userIpAddress = $"{endPoint.Address}:{endPoint.Port}";
                    }
                }
                catch { }

                string userConnectedSince = usr.GetConnectedSinceDurationString();

                Console.WriteLine(string.Format(LocalizationManager.GetString("ListUserEntry"),
                    userUidCompact, username, userIpAddress, userConnectedSince));

            }
        }

        /// <summary>
        /// Handles startAccepting command: recreates listener and restarts accept loop.
        /// </summary>
        private static void HandleStartAcceptingCommand()
        {
            if (Listener != null)
            {
                Console.WriteLine(LocalizationManager.GetString("ListenerAlreadyRunning"));
                return;
            }

            CreateAndStartListener(_currentPort);
            Console.WriteLine(LocalizationManager.GetString("ListenerStartedAccepting"));
        }

        /// <summary>
        /// Handles stopAccepting command: stops listener and prevents new connections.
        /// </summary>
        private static void HandleStopAcceptingCommand()
        {
            if (Listener == null)
            {
                Console.WriteLine(LocalizationManager.GetString("ListenerNotRunning"));
                return;
            }

            AcceptingClients = false;

            // Cleanly breaks AcceptTcpClientAsync without freezing the thread.
            Listener.Stop();
            Listener = null;

            Console.WriteLine(LocalizationManager.GetString("ListenerStopped"));
        }

        /// <summary>
        /// Handles shutdown command: triggers global shutdown.
        /// </summary>
        private static void HandleShutdownCommand()
        {
            Console.WriteLine(LocalizationManager.GetString("ShutdownRequested"));

            Listener?.Stop();
            _acceptCts.Cancel();
        }

        /// <summary>
        /// Prints the localized help panel according to the active language.
        /// </summary>
        private static void PrintHelpPanel()
        {
            string lang = Thread.CurrentThread.CurrentUICulture.TwoLetterISOLanguageName;

            Console.WriteLine();

            switch (lang)
            {
                case "fr":
                    Console.WriteLine("+-----------------------------------------------+");
                    Console.WriteLine("|                   COMMANDES                   |");
                    Console.WriteLine("+-----------------------------------------------+");
                    Console.WriteLine("| liste            : Voir les utilisateurs      |");
                    Console.WriteLine("| expulser <nom>   : Déconnecter un utilisateur |");
                    Console.WriteLine("| limite <nombre>  : Fixer le nombre maximal    |");
                    Console.WriteLine("| accepter         : Autoriser les connexions   |");
                    Console.WriteLine("| bloquer          : Bloquer les connexions     |");
                    Console.WriteLine("| arreter          : Arrêter le serveur         |");
                    Console.WriteLine("| aide ou ?        : Afficher ce panneau        |");
                    Console.WriteLine("+-----------------------------------------------+");
                    Console.WriteLine("| Notes :                                       |");
                    Console.WriteLine("|  - Commandes insensibles à la casse           |");
                    Console.WriteLine("|  - Alias disponibles en anglais et espagnol   |");
                    Console.WriteLine("+-----------------------------------------------+");
                    Console.WriteLine();
                    break;

                case "es":
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("|                   COMANDOS                   |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("| lista            : Ver usuarios conectados   |");
                    Console.WriteLine("| expulsar <nombre>: Desconectar usuario       |");
                    Console.WriteLine("| limite <número>  : Fijar máximo de clientes  |");
                    Console.WriteLine("| aceptar          : Permitir conexiones       |");
                    Console.WriteLine("| bloquear         : Bloquear conexiones       |");
                    Console.WriteLine("| apagar           : Apagar servidor           |");
                    Console.WriteLine("| ayuda o ?        : Mostrar este panel        |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("| Notas:                                       |");
                    Console.WriteLine("|  - Comandos no distinguen mayúsculas/min.    |");
                    Console.WriteLine("|  - Alias disponibles en inglés e francés     |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine();
                    break;

                default:
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("|                   COMMANDS                   |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("| list            : Show connected users       |");
                    Console.WriteLine("| kick <username> : Disconnect a user          |");
                    Console.WriteLine("| limit <number>  : Set maximum client count   |");
                    Console.WriteLine("| accept          : Allow new connections      |");
                    Console.WriteLine("| block           : Block new connections      |");
                    Console.WriteLine("| shutdown        : Stop server gracefully     |");
                    Console.WriteLine("| help or ?       : Show this help panel       |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine("| Notes:                                       |");
                    Console.WriteLine("|  - Commands are case-insensitive             |");
                    Console.WriteLine("|  - Aliases exist in French and Spanish       |");
                    Console.WriteLine("+----------------------------------------------+");
                    Console.WriteLine();
                    break;
            }
        }

        /// <summary>
        /// Reads console input without blocking the main thread.
        /// Continuously processes keystrokes in real time, flushes pending log
        /// messages as they arrive, and maintains a responsive interactive prompt.
        /// </summary>
        private static string ReadLineNonBlocking()
        {
            _inputBuffer.Clear();

            while (true)
            {
                bool logsFlushed = false;

                // Flushes log messages immediately if they arrive during typing
                while (ServerLogger._logQueue.TryDequeue(out var logEntry))
                {
                    logsFlushed = true;

                    Console.Write("\r\n");

                    int firstSpace = logEntry.Message.IndexOf(' ');
                    string prefix = firstSpace > 0 ? logEntry.Message[..firstSpace] : logEntry.Message;
                    string restOfMessage = firstSpace > 0 ? logEntry.Message[firstSpace..] : string.Empty;

                    Console.ForegroundColor = logEntry.Color;
                    Console.Write(prefix);
                    Console.ResetColor();
                    Console.Write(restOfMessage + "\r\n");
                }

                // Reprints the current input buffer after logs are flushed.
                if (logsFlushed)
                {
                    Console.Write("> ");
                    Console.Write(_inputBuffer.ToString());
                }

                // Processes keystrokes normally
                if (Console.KeyAvailable)
                {
                    var pressedKey = Console.ReadKey(intercept: true);

                    if (pressedKey.Key == ConsoleKey.Enter)
                    {
                        string inputBufferStr = _inputBuffer.ToString();
                        _inputBuffer.Clear();
                        return inputBufferStr;
                    }

                    if (pressedKey.Key == ConsoleKey.Backspace)
                    {
                        if (_inputBuffer.Length > 0)
                        {
                            _inputBuffer.Remove(_inputBuffer.Length - 1, 1);
                            Console.Write("\b \b");
                        }
                    }
                    
                    else
                    {
                        _inputBuffer.Append(pressedKey.KeyChar);
                        Console.Write(pressedKey.KeyChar);
                    }
                }

                Thread.Sleep(10);
            }
        }

        /// <summary>
        /// Relays an AES-GCM encrypted message from one user to another.
        /// Forwards the encrypted payload exactly as received,
        /// including nonce, authentication tag, and ciphertext,
        /// without decrypting or modifying the content.
        /// </summary>
        /// <param name="nonce">AES-GCM nonce required for decryption.</param>
        /// <param name="tag">AES-GCM authentication tag used for integrity verification.</param>
        /// <param name="ciphertext">Encrypted message payload.</param>
        /// <param name="senderUid">Sender UID.</param>
        /// <param name="recipientUid">Recipient UID.</param>
        /// <param name="cancellationToken">Cancellation token for async operations.</param>
        /// <returns></returns>
        public static async Task RelayEncryptedMessageToAUser(byte[] nonce, byte[] tag,
        byte[] ciphertext, Guid senderUid, Guid recipientUid, CancellationToken cancellationToken)
        {
            var recipient = Users.FirstOrDefault(user => user.UID == recipientUid);

            if (recipient?.ClientSocket == null || recipient.ClientSocket.Connected != true)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipientUid.ToString(), "Recipient not connected");
                return;
            }

            if (!recipient.IsEstablished)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipientUid.ToString(), "Recipient not established");
                return;
            }

            if (ciphertext == null || ciphertext.Length == 0)
            {
                ServerLogger.LogLocalized("ErrorEmptyCiphertext", ServerLogLevel.Warn,
                    senderUid.ToString(), recipientUid.ToString());
                return;
            }

            var encryptedMessagePacket = new PacketBuilder();
            encryptedMessagePacket.WriteOpCode((byte)PacketOpCode.EncryptedMessage);
            encryptedMessagePacket.WriteUid(senderUid);
            encryptedMessagePacket.WriteUid(recipientUid);
            encryptedMessagePacket.WriteBytesWithLength(nonce);
            encryptedMessagePacket.WriteBytesWithLength(tag);
            encryptedMessagePacket.WriteBytesWithLength(ciphertext);

            var payloadInBytes = encryptedMessagePacket.GetPacketBytes();

            try
            {
                await SendFramedAsync(recipient, payloadInBytes, cancellationToken).ConfigureAwait(false);
                ServerLogger.LogLocalized("EncryptedMessageRelaySuccess", ServerLogLevel.Debug, recipient.Username);
            }
            
            catch (OperationCanceledException)
            {
            }
            
            catch (Exception ex)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipient.Username, ex.Message);
            }
        }

        /// <summary>
        /// Relays a PublicKeyRequest from one user to another. 
        /// The target user will receive a PublicKeyRequest packet containing the requester's UID.
        /// </summary>
        /// <param name="requesterUid">The UID of the user requesting the public key.</param>
        /// <param name="targetUid">The UID of the user whose public key is being requested.</param>
        /// <param name="cancellationToken">The cancellation token for async operations.</param>
        /// <returns></returns>
        public static async Task RelayPublicKeyRequest(Guid requesterUid, Guid targetUid, CancellationToken cancellationToken)
        {
            var snapshotUsers = Users.ToList();
            var targetUser = snapshotUsers.FirstOrDefault(user => user.UID == targetUid);

            if (targetUser?.ClientSocket?.Connected != true)
            {
                return;
            }

            if (!targetUser.IsEstablished)
            {
                ServerLogger.LogLocalized("PublicKeyRequestRelayFailed", ServerLogLevel.Warn,
                    targetUser?.Username ?? targetUid.ToString(), "Target not established");
                return;
            }

            var publicKeyRequestPacket = new PacketBuilder();
            publicKeyRequestPacket.WriteOpCode((byte)PacketOpCode.PublicKeyRequest);
            publicKeyRequestPacket.WriteUid(targetUid);
            publicKeyRequestPacket.WriteUid(requesterUid);

            byte[] publicKeyRequestPacketBytes = publicKeyRequestPacket.GetPacketBytes();
            ServerLogger.Log($"BUILDER_RETURNS_LEN={publicKeyRequestPacketBytes.Length} PREFIX={BitConverter.ToString(publicKeyRequestPacketBytes.Take(Math.Min(24, publicKeyRequestPacketBytes.Length)).ToArray())}", ServerLogLevel.Debug);

            try
            {
                await SendFramedAsync(targetUser, publicKeyRequestPacketBytes, cancellationToken).ConfigureAwait(false);
                ServerLogger.LogLocalized("PublicKeyRequestRelaySuccess", ServerLogLevel.Debug, targetUser.Username);
            }

            catch (OperationCanceledException)
            {
            }

            catch (Exception ex)
            {
                ServerLogger.LogLocalized("PublicKeyRequestRelayFailed", ServerLogLevel.Warn, targetUser.Username, ex.Message);
            }
        }

        /// <summary>
        /// Relays a PublicKeyResponse from one user to another.
        /// </summary>
        /// <param name="originUid">Origin Uid of the user whose public key is being relayed.</param>
        /// <param name="publicKey">Public key bytes to relay.</param>
        /// <param name="requesterUid">Uid of the user who requested the public key.</param>
        /// <param name="cancellationToken">Cancellation token for async operations.</param>
        /// <returns></returns>
        public static async Task RelayPublicKeyToUser(Guid originUid, byte[] publicKey, Guid requesterUid,
            CancellationToken cancellationToken)
        {
            var snapshotUsers = Users.ToList();
            var target = snapshotUsers.FirstOrDefault(usr => usr.UID == requesterUid);

            if (target == null || target.ClientSocket?.Connected != true)
            {
                ServerLogger.LogLocalized("PublicKeyResponseRelayFailed", ServerLogLevel.Warn,
                    requesterUid.ToString(), "Requester not connected");
                return;
            }

            if (!target.IsEstablished)
            {
                ServerLogger.LogLocalized("PublicKeyResponseRelayFailed",
                    ServerLogLevel.Warn, target.Username, "Requester not established");
                return;
            }

            var publicKeyResponsePacket = new PacketBuilder();
            publicKeyResponsePacket.WriteOpCode((byte)PacketOpCode.PublicKeyResponse);
            publicKeyResponsePacket.WriteUid(originUid);
            publicKeyResponsePacket.WriteBytesWithLength(publicKey ?? Array.Empty<byte>());
            publicKeyResponsePacket.WriteUid(requesterUid);

            byte[] publicKeyResponsePacketBytes = publicKeyResponsePacket.GetPacketBytes();

            ServerLogger.Log($"BUILDER_RETURNS_LEN={publicKeyResponsePacketBytes.Length} " +
                $"PREFIX={BitConverter.ToString(publicKeyResponsePacketBytes.Take(Math.Min(24, publicKeyResponsePacketBytes.Length)).ToArray())}",
                ServerLogLevel.Debug);

            try
            {
                // Sends the framed PublicKeyResponse packet to the target user.
                await SendFramedAsync(target, publicKeyResponsePacketBytes, cancellationToken).ConfigureAwait(false);
                ServerLogger.LogLocalized("PublicKeyResponseRelaySuccess", ServerLogLevel.Debug, target.Username);
            }

            catch (OperationCanceledException)
            {

            }

            catch (Exception ex)
            {
                ServerLogger.LogLocalized("PublicKeyResponseRelayFailed", ServerLogLevel.Warn, target.Username, ex.Message);
            }
        }

        /// <summary>
        /// Relays an RSA-OAEP-SHA256 wrapped AES session key
        /// from one user to another without decrypting or modifying it.
        /// Packet format:
        /// [Opcode][SenderUid][RecipientUid][WrappedAesKey]
        /// </summary>
        public static async Task RelayWrappedAesSessionKeyAsync(byte[] wrappedAesKey,
            Guid senderUid, Guid recipientUid, CancellationToken cancellationToken)
        {
            var recipient = Users.FirstOrDefault(user => user.UID == recipientUid);
            var sender = Users.FirstOrDefault(user => user.UID == senderUid);

            if (recipient?.ClientSocket == null || recipient.ClientSocket.Connected != true)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipient?.Username.ToString(), "Recipient not connected");
                return;
            }

            if (!recipient.IsEstablished)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipient.Username.ToString(), "Recipient not established");
                return;
            }

            if (wrappedAesKey == null || wrappedAesKey.Length == 0)
            {
                ServerLogger.LogLocalized("WrappedAesSessionKeyEmpty", ServerLogLevel.Warn,
                    sender?.Username.ToString());
                return;
            }

            var packet = new PacketBuilder();

            packet.WriteOpCode((byte)PacketOpCode.WrappedAesSessionKey);

            packet.WriteUid(senderUid);
            packet.WriteUid(recipientUid);
            packet.WriteBytesWithLength(wrappedAesKey);

            var payloadInBytes = packet.GetPacketBytes();

            try
            {
                await SendFramedAsync(recipient, payloadInBytes, cancellationToken).ConfigureAwait(false);
            }

            catch (OperationCanceledException)
            {
                throw;
            }

            catch (Exception ex)
            {
                ServerLogger.LogLocalized("EncryptedMessageRelayFailed", ServerLogLevel.Warn,
                    recipient?.Username.ToString(), ex.Message);
            }
        }

        /// <summary>
        /// Main accept loop. 
        /// Accepts clients while AcceptingClients is true and the cancellation token is not requested. 
        /// When Listener is stopped, the loop exits gracefully.
        /// </summary>
        private static async Task RunAcceptLoopAsync(CancellationToken token)
        {
            // Accept loop cooperates with cancellation; no busy-wait or CPU spinning.
            while (!token.IsCancellationRequested)
            {
                if (!AcceptingClients || Listener == null)
                {
                    await Task.Delay(200, token).ConfigureAwait(false);
                    continue;
                }

                TcpClient tcpClient;

                try
                {
                    // Accepts a new TCP client asynchronously.
                    // Runs on the caller's synchronization context to avoid starving the threadpool,
                    // ensuring the console input loop remains responsive.
                    tcpClient = await Listener.AcceptTcpClientAsync();
                }

                catch (ObjectDisposedException)
                {
                    // Listener stopped — exits loop.
                    break;
                }

                catch (Exception)
                {
                    await Task.Delay(100, token).ConfigureAwait(false);
                    continue;
                }

                // Enforces MaxClients limit for new connections.
                bool canAcceptNewClients;

                lock (Users)
                {
                    canAcceptNewClients = Users.Count < MaxClients;
                }

                if (!canAcceptNewClients)
                {
                    try
                    {
                        ServerLogger.Log("Connection refused: max clients limit reached.", ServerLogLevel.Warn);
                        tcpClient.Close();
                    }

                    catch { }
                    continue;
                }

                // Handles accepted client on background task with a token for graceful cancellation.
                _ = Task.Run(async () =>
                {
                    // Initializes client as null so it can be referenced safely inside the catch block.
                    ServerConnectionHandler? clientConnectionHandler = null;

                    try
                    {
                        // Gets the network stream from the accepted TCP client.
                        var networkStream = tcpClient.GetStream();

                        // Reads 4-byte big-endian header.
                        byte[] header = await PacketReader.ReadExactAsync(networkStream, 4, token).ConfigureAwait(false);

                        // Reconstructs the payload length by interpreting the 4-byte header as a big-endian integer.
                        // Each byte is shifted into its correct position to rebuild the original 32-bit length value.
                        int payloadLength = (header[0] << 24) | (header[1] << 16) | (header[2] << 8) | header[3];

                        if (payloadLength <= 0 || payloadLength > 65_536)
                        {
                            tcpClient.Close();
                            return;
                        }

                        // Reads payload and parses handshake.
                        byte[] readPayload = await PacketReader.ReadExactAsync(networkStream, payloadLength, token).ConfigureAwait(false);
                        using var memoryStream = new MemoryStream(readPayload);
                        var packetReader = new PacketReader(memoryStream);

                        if ((ChatProtocol.Net.PacketOpCode)await packetReader.ReadByteAsync(token).ConfigureAwait(false) != PacketOpCode.Handshake)
                        {
                            tcpClient.Close();
                            return;
                        }

                        // Username of the connecting client
                        string username = await packetReader.ReadStringAsync(token).ConfigureAwait(false);
                        Guid uid = await packetReader.ReadUidAsync(token).ConfigureAwait(false);

                        // Reads and validates the public key from the handshake payload.
                        int publicKeyLength = await packetReader.ReadInt32NetworkOrderAsync(token).ConfigureAwait(false);
                        const int MaxPublicKeyLength = 65_536;

                        if (publicKeyLength < 0 || publicKeyLength > MaxPublicKeyLength)
                        {
                            tcpClient.Close();
                            return;
                        }

                        byte[] publicKey = await PacketReader.ReadExactAsync(memoryStream, publicKeyLength, token).ConfigureAwait(false);

                        // Initializes client after handshake with the raw public key.
                        // The instance is created only after handshake validation to avoid ghost clients.
                        clientConnectionHandler = new ServerConnectionHandler(tcpClient);

                        clientConnectionHandler.InitializeAfterHandshake(username, uid, publicKey, token);

                        lock (Users)
                        {
                            Users.RemoveAll(user => user.UID == uid);
                            Users.RemoveAll(user => user.Username == username);
                            Users.Add(clientConnectionHandler);
                        }

                        ServerLogger.LogLocalized("ClientConnected", ServerLogLevel.Info, username);

                        // Sends framed HandshakeAck.
                        var handshakeAckPacket = new PacketBuilder();
                        handshakeAckPacket.WriteOpCode((byte)PacketOpCode.HandshakeAck);
                        await SendFramedAsync(clientConnectionHandler, handshakeAckPacket.GetPacketBytes(), token).ConfigureAwait(false);

                        // Broadcasts roster after ack, so all clients get updated keys.
                        await BroadcastRosterAsync(token).ConfigureAwait(false);
                    }

                    catch (OperationCanceledException)
                    {
                        tcpClient.Close();
                    }

                    catch (Exception ex)
                    {
                        ServerLogger.LogLocalized("AcceptLoopClientError", ServerLogLevel.Warn,
                            clientConnectionHandler?.Username ?? "(unknown)", ex.Message);
                        tcpClient.Close();
                    }
                }, token);
            }
        }

        /// <summary>
        /// Synchronous console command loop running on the main thread.
        /// It reads commands in a loop using the non-blocking input reader.
        /// </summary>
        private static void RunCommandLoop(CancellationToken token)
        {
            while (!token.IsCancellationRequested)
            {
                string? lineToRead = ReadLineNonBlocking();

                if (lineToRead == null)
                {
                    continue;
                }

                // Moves to a new line after user input
                Console.WriteLine();

                lineToRead = lineToRead.Trim();

                if (string.IsNullOrWhiteSpace(lineToRead))
                {
                    continue;
                }

                string[] parts = lineToRead.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                string parsedCommand = parts[0].ToLowerInvariant();
                string argument = parts.Length > 1
                    ? string.Join(' ', parts.Skip(1))
                    : string.Empty;

                HandleCommand(parsedCommand, argument);

                // Flushes pending log messages after executing the command.
                // Each log is dequeued, formatted with its color prefix, and written on its own line.
                while (ServerLogger._logQueue.TryDequeue(out var logEntry))
                {
                    Console.WriteLine();

                    int firstSpace = logEntry.Message.IndexOf(' ');
                    string prefix = firstSpace > 0 ? logEntry.Message[..firstSpace] : logEntry.Message;
                    string restOfMessage = firstSpace > 0 ? logEntry.Message[firstSpace..] : string.Empty;

                    Console.ForegroundColor = logEntry.Color;
                    Console.Write(prefix);
                    Console.ResetColor();
                    Console.WriteLine(restOfMessage);
                }

                // Reprints prompt after logs
                Console.Write("> ");
            }
        }

        /// <summary>
        /// Sends a framed payload to a recipient. 
        /// The payload is prefixed with a 4-byte big-endian length header.
        /// </summary>
        /// <param name="recipientConnectionHandler">The recipient ServerConnectionHandler to send the payload to.</param>
        /// <param name="payload">The payload bytes to send.</param>
        /// <param name="cancellationToken">Cancellation token for async operations.</param>
        /// <returns></returns>
        /// <exception cref="ArgumentNullException"></exception>
        /// <exception cref="IOException"></exception>
        public static async Task SendFramedAsync(ServerConnectionHandler recipientConnectionHandler, byte[] payload, CancellationToken cancellationToken = default)
        {
            if (recipientConnectionHandler == null)
            {
                throw new ArgumentNullException(nameof(recipientConnectionHandler));
            }

            if (payload == null)
            {
                throw new ArgumentNullException(nameof(payload));
            }

            // Each client has its own semaphore so that only one send operation can run at a time.
            // This prevents two threads from writing to the same NetworkStream simultaneously,
            // which would corrupt the length‑prefixed framing.
            // The semaphore is retrieved (or created if missing) from a dictionary keyed by the client's UID.
            // Once the send is finished, the semaphore is released so the next send can proceed safely.
            var sendSemaphore = _sendSemaphores.GetOrAdd(recipientConnectionHandler.UID, _ => new SemaphoreSlim(1, 1));
            await sendSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);

            try
            {
                var tcpSocket = recipientConnectionHandler.ClientSocket;
                var networkStream = tcpSocket?.GetStream();

                if (networkStream == null || tcpSocket?.Connected != true)
                {
                    throw new IOException("Recipient NetworkStream is unavailable or socket not connected.");
                }

                int payloadLength = payload.Length;
                byte[] headerByte = new byte[4];
                headerByte[0] = (byte)(payloadLength >> 24);
                headerByte[1] = (byte)(payloadLength >> 16);
                headerByte[2] = (byte)(payloadLength >> 8);
                headerByte[3] = (byte)payloadLength;

                ServerLogger.Log($"OUTGOING_FRAME_HEADER={BitConverter.ToString(headerByte)} LEN={payload.Length}", ServerLogLevel.Debug);
                ServerLogger.Log($"BUILT_PAYLOAD_LEN={payload.Length}", ServerLogLevel.Debug);

                int prefixLength = Math.Min(16, payload.Length);
                if (prefixLength > 0)
                {
                    var prefixBytes = new byte[prefixLength];
                    Array.Copy(payload, 0, prefixBytes, 0, prefixLength);
                    ServerLogger.Log($"OUTGOING_FRAME_PAYLOAD_PREFIX={BitConverter.ToString(prefixBytes)}", ServerLogLevel.Debug);
                }

                try
                {
                    // WriteAsync is fully asynchronous; no thread blocking during network I/O.
                    await networkStream.WriteAsync(headerByte, 0, headerByte.Length, cancellationToken).ConfigureAwait(false);

                    if (payload.Length > 0)
                    {
                        await networkStream.WriteAsync(payload, 0, payload.Length, cancellationToken).ConfigureAwait(false);
                    }

                    // FlushAsync ensures immediate delivery without blocking the thread.
                    await networkStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }

                catch (IOException ioEx)
                {

                   ServerLogger.Log($"NetworkStream write failed: {ioEx.Message}");
                }
            }

            finally
            {
                // Releases the semaphore to allow the next send operation to proceed.
                sendSemaphore.Release();
            }
        }

        /// <summary>
        /// Stop accepting new clients, disconnects all connected users 
        /// and cleans up resources to prepare for server shutdown.
        /// </summary>
        /// <param name="cancellationToken"></param>
        /// <returns></returns>
        public static async Task ShutdownAsync(CancellationToken cancellationToken)
        {
            Console.WriteLine(LocalizationManager.GetString("ServerShutdown"));

            Listener?.Stop();
            _acceptCts?.Cancel();

            try
            {
                await BroadcastForceDisconnect(cancellationToken).ConfigureAwait(false);
            }

            catch (OperationCanceledException)
            {

            }

            catch (Exception ex)
            {
                ServerLogger.LogLocalized("BroadcastForceDisconnectFailed", ServerLogLevel.Warn, ex.Message);
            }

            // Waits briefly to ensure all disconnect packets are sent before closing sockets.
            await Task.Delay(100, cancellationToken).ContinueWith(_ => { });

            lock (Users)
            {
                // Disposes all client sockets to ensure proper cleanup of resources.
                foreach (var usr in Users.ToList())
                {
                    usr.ClientSocket?.Dispose();
                }

                Users.Clear();
            }

            // Cleans up the send cancellation token sources to avoid memory leaks.
            _acceptCts?.Dispose();
            _acceptCts = new CancellationTokenSource();

            Console.WriteLine(LocalizationManager.GetString("ServerShutdownComplete"));
        }
    }
}

