/// <file>EncryptionPipeline.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using ChatClient.MVVM.Model;
using ChatClient.MVVM.ViewModel;
using ChatClient.Net;
using ChatClient.Properties;
using System.Collections.ObjectModel;

namespace ChatClient.Helpers
{
    /// <summary>
    /// Central encryption orchestrator.
    /// Coordinates RSA key synchronization, AES session establishment,
    /// and readiness evaluation for UI lock indicator.
    /// Keeps encryption logic isolated from UI and network layers.
    /// </summary>
    public class EncryptionPipeline
    {
        private readonly ClientConnection _clientConnection;
        private readonly Action<Action> _uiThreadInvoke;
        private readonly MainViewModel _mainViewModel;

        /// <summary>
        /// Stores AES session keys per peer.
        /// AES keys are generated locally and wrapped via RSA for transport.
        /// </summary>
        private readonly Dictionary<Guid, byte[]> _aesSessionKeysByPeer = new();

        /// <summary>
        /// Live RSA key registry bound to monitor window.
        /// </summary>
        public ObservableCollection<PublicKeyEntry> KnownPublicKeys { get; }
            = new ObservableCollection<PublicKeyEntry>();

        /// <summary>
        /// Local RSA public key (DER).
        /// </summary>
        public byte[] PublicKeyDer { get; set; }

        /// <summary>
        /// Exposes established AES session keys (read-only).
        /// Used by ClientConnection for message encryption/decryption.
        /// </summary>
        public IReadOnlyDictionary<Guid, byte[]> PeerSessionKeys => _aesSessionKeysByPeer;

        /// <summary>
        /// Initializes encryption pipeline.
        /// Requires ViewModel, ClientConnection, and UI dispatcher callback.
        /// </summary>
        public EncryptionPipeline(MainViewModel viewModel, ClientConnection clientConnection, Action<Action> uiThreadInvoke)
        {
            _mainViewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
            _clientConnection = clientConnection ?? throw new ArgumentNullException(nameof(clientConnection));
            _uiThreadInvoke = uiThreadInvoke ?? throw new ArgumentNullException(nameof(uiThreadInvoke));

            // Triggers static constructor of EncryptionHelper (RSA keypair generation)
            _ = EncryptionHelper.PublicKeyDer;

            // Initializes local RSA public key
            PublicKeyDer = EncryptionHelper.PublicKeyDer;
        }

        /// <summary>
        /// Produces a short Base64 excerpt for monitor display.
        /// Prevents exposing full RSA key material in UI.
        /// </summary>
        private string ComputeExcerpt(byte[]? rsaKeyDer)
        {
            if (rsaKeyDer == null || rsaKeyDer.Length == 0)
            {
                return string.Empty;
            }

            string base64 = Convert.ToBase64String(rsaKeyDer);
            return base64.Length > 20 ? base64.Substring(0, 20) + "...." : base64;
        }

        /// <summary>
        /// Disables encryption by clearing all AES session keys.
        /// Marks all peer entries as missing AES session and updates UI state.
        /// </summary>
        public void DisableEncryption()
        {
            // Clears all AES session keys
            _aesSessionKeysByPeer.Clear();

            // Updates UI-bound entries
            _uiThreadInvoke(() =>
            {
                foreach (var entry in KnownPublicKeys)
                {
                    entry.HasAesSessionKey = false;
                    entry.StatusText = _mainViewModel.MissingAesSessionText;
                }
            });
        }

        /// <summary>
        /// Establishes AES session keys with peers.
        /// Generates a fresh AES key, wraps it via RSA, sends it to peer,
        /// and marks peer entry as valid once local session key is stored.
        /// </summary>
        private async Task<bool> EstablishSessionKeysAsync(CancellationToken cancellationToken)
        {
            if (_mainViewModel.LocalUser == null)
            {
                return false;
            }

            // Builds a list of all peers except the local user.
            // LINQ is used here because it expresses filtering intent clearly
            // and avoids manual loops that are more error-prone.
            var peerUsers = _mainViewModel.Users
                .Where(user => user.UID != _mainViewModel.LocalUser.UID)
                .ToList();

            // Solo mode: marks local entry valid
            if (peerUsers.Count == 0)
            {
                byte[] localAesKey = EncryptionHelper.GenerateAesSessionKey();

                _aesSessionKeysByPeer[_mainViewModel.LocalUser.UID] = localAesKey;

                var localEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == 
                _mainViewModel.LocalUser.UID);

                if (localEntry != null)
                {
                    localEntry.HasAesSessionKey = true;
                    localEntry.StatusText = _mainViewModel.ValidAesSessionText;
                }

                return true;
            }

            try
            {
                foreach (var peerUser in peerUsers)
                {
                    var peerKeyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == peerUser.UID);
                    if (peerKeyEntry == null || peerKeyEntry.PublicKeyDer == null || peerKeyEntry.PublicKeyDer.Length == 0)
                    {
                        // RSA key missing → cannot establish AES session
                        continue;
                    }

                    // Generates a fresh AES key for this peer
                    byte[] generatedAesKey = EncryptionHelper.GenerateAesSessionKey();

                    // Wraps AES key with peer RSA public key
                    // This ensures confidentiality of the AES key during transport.
                    byte[] wrappedAesKey = EncryptionHelper.WrapAesKeyWithRsa(generatedAesKey, peerKeyEntry.PublicKeyDer);

                    // Sends wrapped AES key to peer
                    await _clientConnection.SendWrappedSessionKeyToPeerAsync(peerUser.UID, wrappedAesKey, cancellationToken)
                        .ConfigureAwait(false);

                    ClientLogger.Log($"AES key generated and sent to {peerUser.Username}", ClientLogLevel.Info);

                    // Stores local AES session key
                    _aesSessionKeysByPeer[peerUser.UID] = generatedAesKey;
                }

                // Marks peers as valid (RSA OK + AES OK)
                // _uiThreadInvoke is required because KnownPublicKeys is bound to UI.
                // Updating ObservableCollection from a background thread would cause runtime exceptions.
                _uiThreadInvoke(() =>
                {
                    foreach (var peerUser in peerUsers)
                    {
                        var peerKeyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == peerUser.UID);
                        if (peerKeyEntry != null && _aesSessionKeysByPeer.ContainsKey(peerUser.UID))
                        {
                            peerKeyEntry.HasAesSessionKey = true;
                            peerKeyEntry.StatusText = _mainViewModel.ValidAesSessionText;
                        }
                    }
                });

                var localEntry = KnownPublicKeys
                .FirstOrDefault(entry => entry.UID == _mainViewModel.LocalUser.UID);

                if (localEntry != null)
                {
                    localEntry.HasAesSessionKey = true;
                    localEntry.StatusText = _mainViewModel.ValidAesSessionText;
                }

                return true;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                ClientLogger.Log($"AES session setup fails: {exception.Message}", ClientLogLevel.Error);
                return false;
            }
        }

        /// <summary>
        /// Evaluates encryption readiness.
        /// All peers must have RSA keys and AES sessions established.
        /// Drives lock icon state in UI.
        /// </summary>
        public bool EvaluateEncryptionState()
        {
            if (!Settings.Default.EncryptMessages || _mainViewModel.LocalUser == null)
            {
                return false;
            }

            Guid localUserUid = _mainViewModel.LocalUser.UID;

            // Builds list of peers
            var peerUsers = _mainViewModel.Users
                .Where(user => user.UID != localUserUid)
                .ToList();

            // Syncs KnownPublicKeys with roster
            // _uiThreadInvoke ensures UI-bound collection updates occur on UI thread.
            _uiThreadInvoke(() =>
            {
                foreach (var user in _mainViewModel.Users)
                {
                    string rsaExcerpt = ComputeExcerpt(user.PublicKeyDer);

                    var keyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == user.UID);
                    if (keyEntry != null)
                    {
                        keyEntry.Username = user.Username;
                        keyEntry.KeyExcerpt = rsaExcerpt;
                        keyEntry.IsLocal = (user.UID == localUserUid);
                        keyEntry.PublicKeyDer = user.PublicKeyDer ?? Array.Empty<byte>();
                        keyEntry.StatusText = keyEntry.HasAesSessionKey
                            ? _mainViewModel.ValidAesSessionText
                            : _mainViewModel.MissingAesSessionText;
                    }
                }

                var staleEntries = KnownPublicKeys
                    .Where(entry => !_mainViewModel.Users.Any(user => user.UID == entry.UID))
                    .ToList();

                foreach (var staleEntry in staleEntries)
                {
                    KnownPublicKeys.Remove(staleEntry);
                }
            });

            bool allPeersReady;

            if (peerUsers.Count == 0)
            {
                // Solo mode: only local entry matters
                allPeersReady = KnownPublicKeys.Any(entry => entry.IsLocal && entry.HasAesSessionKey);
            }
           
            else
            {
                // Multi-user: all peers must be valid
                allPeersReady = peerUsers.All(peerUser =>
                {
                    var keyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == peerUser.UID);
                    return keyEntry != null && keyEntry.HasAesSessionKey;
                });
            }

            return allPeersReady;
        }

        /// <summary>
        /// Initializes encryption.
        /// Ensures RSA material, injects local entry, syncs RSA keys,
        /// then establishes AES sessions with peers.
        /// </summary>
        public async Task<bool> InitializeEncryptionAsync(CancellationToken cancellationToken)
        {
            if (_mainViewModel == null || _mainViewModel.LocalUser == null)
            {
                return false;
            }

            // Ensures RSA public key exists
            if ((_mainViewModel.LocalUser.PublicKeyDer == null || _mainViewModel.LocalUser.PublicKeyDer.Length == 0) &&
                EncryptionHelper.PublicKeyDer != null && EncryptionHelper.PublicKeyDer.Length > 0)
            {
                _mainViewModel.LocalUser.PublicKeyDer = EncryptionHelper.PublicKeyDer;
            }

            // Ensures RSA private key exists
            if ((_mainViewModel.LocalUser.PrivateKeyDer == null || _mainViewModel.LocalUser.PrivateKeyDer.Length == 0) &&
                EncryptionHelper.PrivateKeyDer != null && EncryptionHelper.PrivateKeyDer.Length > 0)
            {
                _mainViewModel.LocalUser.PrivateKeyDer = EncryptionHelper.PrivateKeyDer;
            }

            // Injects local RSA key into KnownPublicKeys
            if (_mainViewModel.LocalUser.PublicKeyDer != null && _mainViewModel.LocalUser.PublicKeyDer.Length > 0)
            {
                Guid localUserUid = _mainViewModel.LocalUser.UID;
                string rsaExcerpt = ComputeExcerpt(_mainViewModel.LocalUser.PublicKeyDer);

                var existingEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == localUserUid);

                if (existingEntry != null)
                {
                    existingEntry.KeyExcerpt = rsaExcerpt;
                    existingEntry.Username = _mainViewModel.LocalUser.Username;
                    existingEntry.IsLocal = true;
                    existingEntry.StatusText = _mainViewModel.ValidAesSessionText;
                }
                else
                {
                    _uiThreadInvoke(() =>
                    {
                        KnownPublicKeys.Add(new PublicKeyEntry
                        {
                            UID = localUserUid,
                            Username = _mainViewModel.LocalUser.Username,
                            KeyExcerpt = rsaExcerpt,
                            PublicKeyDer = _mainViewModel.LocalUser.PublicKeyDer,
                            IsLocal = true,
                            StatusText = _mainViewModel.ValidAesSessionText,
                            HasAesSessionKey = false
                        });
                    });
                }
            }

            bool rsaSyncSucceeded = await SyncKeysAsync(cancellationToken).ConfigureAwait(false);
            if (!rsaSyncSucceeded)
            {
                return false;
            }

            bool aesSetupSucceeded = await EstablishSessionKeysAsync(cancellationToken).ConfigureAwait(false);

            bool encryptionReady = aesSetupSucceeded && EvaluateEncryptionState();
            return encryptionReady;
        }

        /// <summary>
        /// Stores an incoming AES session key for a peer and updates its status.
        /// Used after receiving a wrapped AES key from the network.
        /// </summary>
        public void RegisterIncomingSessionKey(Guid peerUid, byte[] aesKey)
        {
            if (peerUid == Guid.Empty || aesKey == null || aesKey.Length == 0)
            {
                ClientLogger.Log("RegisterIncomingSessionKey: invalid parameters.", ClientLogLevel.Warn);
                return;
            }

            // Stores AES key for this peer
            _aesSessionKeysByPeer[peerUid] = aesKey;

            // Updates PublicKeyEntry status if present
            var peerEntry = App.ViewModel.EncryptionPipeline.KnownPublicKeys.FirstOrDefault(entry => entry.UID == peerUid);
            
            if (peerEntry != null)
            {
                // Marks AES session as established
                peerEntry.HasAesSessionKey = true;

                // Updates the localized status text.
                peerEntry.StatusText = App.ViewModel.ValidAesSessionText;
            }

            // Re-evaluates encryption readiness (updates lock icon and tooltip)
            EvaluateEncryptionState();

            ClientLogger.Log($"AES session key registered for peer {peerEntry?.Username}.", ClientLogLevel.Info);
        }

        /// <summary>
        /// Synchronizes RSA public keys with peers.
        /// Publishes local key, requests missing keys,
        /// and waits until all RSA keys are received.
        /// </summary>
        public async Task<bool> SyncKeysAsync(CancellationToken cancellationToken)
        {
            if (_mainViewModel?.LocalUser?.PublicKeyDer == null ||
                _mainViewModel.LocalUser.PublicKeyDer.Length == 0)
            {
                return false;
            }

            try
            {
                var peerUserUids = _mainViewModel.Users
                    .Where(user => user.UID != _mainViewModel.LocalUser.UID)
                    .Select(user => user.UID)
                    .ToList();

                // Solo mode: RSA ready
                if (peerUserUids.Count == 0 && !_mainViewModel.IsFirstRosterSnapshot)
                {
                    return true;
                }

                // Publishes local RSA key
                await _clientConnection.SendPublicKeyToServerAsync(
                    _mainViewModel.LocalUser.UID,
                    _mainViewModel.LocalUser.PublicKeyDer,
                    _mainViewModel.LocalUser.UID,
                    cancellationToken).ConfigureAwait(false);

                // Identifies missing RSA keys
                var missingRsaPeerUids = peerUserUids
                    .Where(uid =>
                    {
                        var keyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == uid);
                        return keyEntry == null || keyEntry.PublicKeyDer == null || keyEntry.PublicKeyDer.Length == 0;
                    })
                    .ToList();

                foreach (var missingUid in missingRsaPeerUids)
                {
                    await _clientConnection.SendRequestToPeerForPublicKeyAsync(missingUid, cancellationToken)
                        .ConfigureAwait(false);
                }

                TimeSpan rsaSyncTimeout = TimeSpan.FromSeconds(5);
                DateTime rsaSyncStartTime = DateTime.UtcNow;

                while (true)
                {
                    var stillMissingRsaPeerUids = peerUserUids
                        .Where(uid =>
                        {
                            var keyEntry = KnownPublicKeys.FirstOrDefault(entry => entry.UID == uid);
                            return keyEntry == null || keyEntry.PublicKeyDer == null || keyEntry.PublicKeyDer.Length == 0;
                        })
                        .ToList();

                    if (stillMissingRsaPeerUids.Count == 0)
                    {
                        return true;
                    }

                    if (DateTime.UtcNow - rsaSyncStartTime > rsaSyncTimeout)
                    {
                        return false;
                    }

                    await Task.Delay(200, cancellationToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Exception exception)
            {
                ClientLogger.Log($"RSA sync fails: {exception.Message}", ClientLogLevel.Error);
                return false;
            }
        }
    }
}
