/// <file>EncryptionHelper.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

/// <summary>
/// Technical note:
///  RSA is a widely adopted asymmetric encryption algorithm used in SSL/TLS,
///  digital signatures, and secure messaging. Its strength lies in the mathematical
///  difficulty of factoring large prime numbers, allowing secure key exchange without
///  sharing secrets.
///
///  The implementation uses a 2048-bit key size, which offers strong security while
///  maintaining reasonable performance for short messages. OAEP padding (Optimal
///  Asymmetric Encryption Padding) introduces randomness, ensuring that identical
///  inputs produce different ciphertexts and preventing pattern-based attacks.
///
///  AES-GCM is a modern symmetric cipher mode that provides confidentiality,
///  and integrity, and authenticity. It produces a ciphertext, a nonce, and an
///  authentication tag. The tag ensures that the message has not been modified.
///  A 256-bit AES key, a 12-byte nonce, and a 16-byte tag are used.
///
///  All cryptographic operations rely on .NET's built-in RSA and AES-GCM classes,
///  making the solution portable and secure without external dependencies.
/// </summary>

using System;
using System.Security.Cryptography;
using System.Text;

namespace ChatClient.Helpers
{
    /// <summary>
    /// Provides RSA and AES-GCM helper methods for secure message exchange.
    /// • Generates one RSA key pair at startup.
    /// • Publishes the public key as DER for handshake.
    /// • Retains the private key locally for decryption.
    /// • Uses RSA-OAEP SHA-256 for wrapping AES session keys.
    /// • Uses AES-256-GCM for message encryption and decryption.
    /// </summary>
    public class EncryptionHelper
    {
        /// <summary>Holds the public key as DER-encoded bytes.</summary>
        public static byte[] PublicKeyDer { get; private set; }

        /// <summary>Holds the private key as DER-encoded bytes.</summary>
        public static byte[] PrivateKeyDer { get; private set; }

        /// <summary>Internal RSA instance that stores the in-memory key pair.</summary>
        private static readonly RSA rsaInstance;

        /// <summary>
        /// Initializes RSA key material and exports public/private keys as DER.
        /// </summary>
        static EncryptionHelper()
        {
            // Creates a new 2048-bit RSA key pair.
            rsaInstance = RSA.Create(2048);

            // Exports public key as DER (PKCS#1 RSAPublicKey).
            PublicKeyDer = rsaInstance.ExportRSAPublicKey();

            // Exports private key as DER (PKCS#1 RSAPrivateKey).
            PrivateKeyDer = rsaInstance.ExportRSAPrivateKey();

            // Logs initialization for debugging and audit.
            ClientLogger.Log("EncryptionHelper initialized with RSA 2048 key pair.", ClientLogLevel.Info);
        }

        /// <summary>
        /// Generates a new AES-256 session key using a secure random generator.
        /// </summary>
        /// <returns>Fresh AES session key bytes.</returns>
        public static byte[] GenerateAesSessionKey()
        {
            byte[] aesSessionKey = new byte[32];

            // Fills AES key with cryptographically secure random bytes.
            RandomNumberGenerator.Fill(aesSessionKey);

            return aesSessionKey;
        }

        /// <summary>
        /// Encrypts plaintext using AES-256-GCM.
        /// Produces ciphertext, nonce, and authentication tag.
        /// </summary>
        /// <param name="aesKey">AES session key used for encryption.</param>
        /// <param name="plaintext">Plaintext bytes to encrypt.</param>
        /// <param name="nonce">Output nonce generated for this encryption.</param>
        /// <param name="tag">Output authentication tag produced by AES-GCM.</param>
        /// <returns>Ciphertext bytes.</returns>
        public static byte[] EncryptMessageAesGcm(byte[] aesKey, byte[] plaintext, out byte[] nonce, out byte[] tag)
        {
            if (aesKey == null || aesKey.Length == 0)
            {
                throw new ArgumentException("AES key must not be null or empty.", nameof(aesKey));
            }

            if (plaintext == null)
            {
                throw new ArgumentNullException(nameof(plaintext));
            }

            // Allocates nonce and tag.
            nonce = new byte[12];
            tag = new byte[16];

            // Generates a secure random nonce.
            RandomNumberGenerator.Fill(nonce);

            byte[] ciphertext = new byte[plaintext.Length];

            // Creates AES-GCM instance bound to the provided key and tag size.
            using (AesGcm aesGcm = new AesGcm(aesKey, tag.Length))
            {
                // Encrypts plaintext and produces ciphertext and authentication tag.
                aesGcm.Encrypt(nonce, plaintext, ciphertext, tag);
            }

            return ciphertext;
        }

        /// <summary>
        /// Decrypts AES-256-GCM ciphertext.
        /// Validates the authentication tag and throws on integrity failure.
        /// </summary>
        /// <param name="aesKey">AES session key used for decryption.</param>
        /// <param name="nonce">Nonce used during encryption.</param>
        /// <param name="tag">Authentication tag produced by AES-GCM.</param>
        /// <param name="ciphertext">Encrypted payload to decrypt.</param>
        /// <returns>Plaintext bytes.</returns>
        public static byte[] DecryptMessageAesGcm(byte[] aesKey, byte[] nonce, byte[] tag, byte[] ciphertext)
        {
            if (aesKey == null || aesKey.Length == 0)
            {
                throw new ArgumentException("AES key must not be null or empty.", nameof(aesKey));
            }

            if (nonce == null || nonce.Length == 0)
            {
                throw new ArgumentException("Nonce must not be null or empty.", nameof(nonce));
            }

            if (tag == null || tag.Length == 0)
            {
                throw new ArgumentException("Tag must not be null or empty.", nameof(tag));
            }

            if (ciphertext == null)
            {
                throw new ArgumentNullException(nameof(ciphertext));
            }

            byte[] plaintext = new byte[ciphertext.Length];

            // Creates AES-GCM instance bound to the provided key and tag size.
            using (AesGcm aesGcm = new AesGcm(aesKey, tag.Length))
            {
                // Decrypts ciphertext and validates authentication tag.
                aesGcm.Decrypt(nonce, ciphertext, tag, plaintext);
            }

            return plaintext;
        }

        /// <summary>
        /// Wraps an AES session key using RSA-OAEP SHA-256.
        /// Encrypts the AES key with the peer's RSA public key.
        /// </summary>
        /// <param name="aesKey">AES session key to wrap.</param>
        /// <param name="rsaPublicKeyDer">Peer RSA public key in DER format.</param>
        /// <returns>RSA-encrypted AES session key bytes.</returns>
        public static byte[] WrapAesKeyWithRsa(byte[] aesKey, byte[] rsaPublicKeyDer)
        {
            if (aesKey == null || aesKey.Length == 0)
            {
                throw new ArgumentException("AES key must not be null or empty.", nameof(aesKey));
            }

            if (rsaPublicKeyDer == null || rsaPublicKeyDer.Length == 0)
            {
                throw new ArgumentException("RSA public key must not be null or empty.", nameof(rsaPublicKeyDer));
            }

            using (RSA rsa = RSA.Create())
            {
                // Imports peer public key from DER bytes.
                rsa.ImportRSAPublicKey(rsaPublicKeyDer, out _);

                // Encrypts AES key using RSA-OAEP SHA-256.
                byte[] wrappedAesKey = rsa.Encrypt(aesKey, RSAEncryptionPadding.OaepSHA256);

                return wrappedAesKey;
            }
        }

        /// <summary>
        /// Unwraps an AES session key using RSA-OAEP SHA-256.
        /// Decrypts the wrapped key with the local RSA private key.
        /// </summary>
        /// <param name="wrappedAesKey">RSA-encrypted AES session key.</param>
        /// <param name="rsaPrivateKeyDer">RSA private key in DER format.</param>
        /// <returns>Decrypted AES session key bytes.</returns>
        public static byte[] UnwrapAesKeyWithRsa(byte[] wrappedAesKey, byte[] rsaPrivateKeyDer)
        {
            if (wrappedAesKey == null || wrappedAesKey.Length == 0)
            {
                throw new ArgumentException("Wrapped AES key must not be null or empty.", nameof(wrappedAesKey));
            }

            if (rsaPrivateKeyDer == null || rsaPrivateKeyDer.Length == 0)
            {
                throw new ArgumentException("RSA private key must not be null or empty.", nameof(rsaPrivateKeyDer));
            }

            using (RSA rsa = RSA.Create())
            {
                // Imports private key from DER bytes.
                rsa.ImportRSAPrivateKey(rsaPrivateKeyDer, out _);

                // Decrypts AES key using RSA-OAEP SHA-256.
                byte[] aesKey = rsa.Decrypt(wrappedAesKey, RSAEncryptionPadding.OaepSHA256);

                return aesKey;
            }
        }

        /// <summary>
        /// Converts a UTF-8 string to bytes.
        /// </summary>
        /// <param name="text">Text to convert.</param>
        /// <returns>UTF-8 encoded bytes.</returns>
        public static byte[] ToUtf8Bytes(string text)
        {
            if (text == null)
            {
                throw new ArgumentNullException(nameof(text));
            }

            return Encoding.UTF8.GetBytes(text);
        }

        /// <summary>
        /// Converts UTF-8 bytes to a string.
        /// </summary>
        /// <param name="bytes">UTF-8 encoded bytes.</param>
        /// <returns>Decoded string.</returns>
        public static string FromUtf8Bytes(byte[] bytes)
        {
            if (bytes == null)
            {
                throw new ArgumentNullException(nameof(bytes));
            }

            return Encoding.UTF8.GetString(bytes);
        }
    }
}
