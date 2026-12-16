/// <file>PublicKeyEntry.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using System;
using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace ChatClient.MVVM.Model
{
    /// <summary>
    /// Represents a single public key entry displayed in the monitor.
    /// Contains raw data and computed validation logic, but no localization.
    /// </summary>
    public class PublicKeyEntry : INotifyPropertyChanged
    {
        private bool _isLocal;
        private bool _hasAesSessionKey;
        private string _keyExcerpt = string.Empty;
        private string _statusText = string.Empty;
        private Guid _uid;
        private string _username = string.Empty;

        /// <summary>
        /// True when an AES session key has been successfully established with this peer.
        /// This indicates that encrypted communication (AES‑GCM) is possible for this user.
        /// </summary>
        public bool HasAesSessionKey
        {
            get => _hasAesSessionKey;
            set
            {
                if (_hasAesSessionKey == value)
                {
                    return;
                }

                _hasAesSessionKey = value;
                OnPropertyChanged(nameof(HasAesSessionKey));
            }
        }

        /// <summary>
        /// Short Base64 excerpt of the peer’s RSA public key, used only for display
        /// in the monitor window to provide a compact visual identifier.
        /// </summary>
        public string KeyExcerpt
        {
            get => _keyExcerpt;
            set
            {
                _keyExcerpt = value;
                OnPropertyChanged();
            }
        }

        /// <summary>
        /// True if this entry represents the local client's own key.
        /// </summary>
        public bool IsLocal
        {
            get => _isLocal;
            set { _isLocal = value; OnPropertyChanged(); }
        }

        /// <summary>
        /// Unique identifier of the user this entry refers to.
        /// </summary>
        public Guid UID
        {
            get => _uid;
            set { _uid = value; OnPropertyChanged(); }
        }

        /// <summary>
        /// Username associated with this entry.
        /// </summary>
        public string Username
        {
            get => _username;
            set { _username = value; OnPropertyChanged(); }
        }

        /// <summary>
        /// RSA public key (DER format) received from the peer.
        /// Used to establish or renew the AES session key for encrypted communication.
        /// </summary>
        public byte[] PublicKeyDer { get; set; } = Array.Empty<byte>();

        /// <summary>
        /// Localized AES session status text injected by the ViewModel.
        /// Reflects whether an AES session key is available for this peer.
        /// </summary>
        public string StatusText
        {
            get => _statusText;
            set 
            {   _statusText = value; 
                OnPropertyChanged(); 
            }
        }

        public event PropertyChangedEventHandler? PropertyChanged;
        protected void OnPropertyChanged([CallerMemberName] string? name = null)
            => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    }
}

