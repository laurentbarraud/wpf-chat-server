/// <file>ServerLogger.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using System;
using System.Collections.Concurrent;

namespace ChatServer.Helpers
{
    /// <summary>
    /// Defines severity levels for log messages.
    /// </summary>
    public enum ServerLogLevel
    {
        Info,
        Debug,
        Warn,
        Error
    }

    /// <summary>
    /// Provides centralized logging for the server with support for verbosity levels and localization.  
    /// Filters debug messages based on build configuration or runtime flags.  
    /// Supports localized output using resource keys and optional formatting arguments.  
    /// Intended for use across all server components to ensure consistent and maintainable log output.
    /// </summary>
    public static class ServerLogger
    {
        /// <summary>
        /// Indicates whether debug-level logs should be displayed.  
        /// Typically set in Program.cs based on build configuration or command-line arguments.
        /// </summary>
        public static bool IsDebugEnabled { get; set; } = false;

        /// <summary>
        /// Thread-safe queue storing pending log entries. 
        /// Each entry contains both the formatted message and the color to apply when printing.
        /// </summary>
        public static readonly ConcurrentQueue<(ConsoleColor Color, string Message)> _logQueue = new();

        /// <summary>
        /// Logs a raw message with timestamp and severity prefix.
        /// Skips debug messages if debug mode is disabled.
        /// <param name="message">The message to display.</param>
        /// <param name="level">The severity level of the message.</param>
        /// </summary>
        public static void Log(string message, ServerLogLevel level = ServerLogLevel.Info)
        {
            if (level == ServerLogLevel.Debug && !IsDebugEnabled)
            {
                return;
            }

            // Selects color based on severity
            ConsoleColor consoleColor;

            switch (level)
            {
                case ServerLogLevel.Info:
                    consoleColor = ConsoleColor.Green;
                    break;

                case ServerLogLevel.Warn:
                    consoleColor = ConsoleColor.Yellow;
                    break;

                case ServerLogLevel.Error:
                    consoleColor = ConsoleColor.Red;
                    break;

                case ServerLogLevel.Debug:
                    consoleColor = ConsoleColor.Cyan;
                    break;

                default:
                    consoleColor = ConsoleColor.Gray;
                    break;
            }

            // Selects prefix based on severity
            string prefix;

            switch (level)
            {
                case ServerLogLevel.Info:
                    prefix = LocalizationManager.GetString("LogPrefixInfo") + " ";
                    break;

                case ServerLogLevel.Warn:
                    prefix = LocalizationManager.GetString("LogPrefixWarn") + " ";
                    break;

                case ServerLogLevel.Error:
                    prefix = LocalizationManager.GetString("LogPrefixError") + " ";
                    break;

                case ServerLogLevel.Debug:
                    prefix = LocalizationManager.GetString("LogPrefixDebug") + " ";
                    break;

                default:
                    prefix = LocalizationManager.GetString("LogPrefixDebug") + " ";
                    break;
            }

            // Enqueues the formatted log message along with its color so the
            // command loop can safely print it without corrupting Console.ReadLine().
            string timestamp = DateTime.Now.ToString("dd.MM.yyyy HH:mm:ss");
            string finalMessage = $"{prefix}[{timestamp}] {message}";

            _logQueue.Enqueue((consoleColor, finalMessage));
        }

        /// <summary>
        /// Logs a localized message using a resource key and up to two optional string arguments.
        /// Retrieves the corresponding template from the LocalizationManager and formats it with the provided values.
        /// Falls back to the key itself if no template is found.
        /// </summary>
        /// <param name="messageKey">The localization key identifying the message template.</param>
        /// <param name="level">The severity level to apply to the log entry.</param>
        /// <param name="arg1">Optional first argument to inject into the template.</param>
        /// <param name="arg2">Optional second argument to inject into the template.</param>
        public static void LogLocalized(string messageKey, ServerLogLevel level, string? arg1 = null, string? arg2 = null)
        {
            var template = LocalizationManager.GetString(messageKey) ?? messageKey;
            var message = string.Format(template, arg1 ?? "", arg2 ?? "");
            Log(message, level);
        }
    }
}
