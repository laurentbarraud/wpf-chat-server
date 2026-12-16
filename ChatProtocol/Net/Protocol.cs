/// <file>Protocol.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using System;

namespace ChatProtocol.Net
{
    /// <summary>
    /// Defines all opcodes used in the chat protocol.
    /// </summary>
    public enum PacketOpCode : byte
    {
        /// <summary>
        /// Client handshake packet.
        /// Contains: Username; UserId; Public key as DER bytes (PKCS#1 RSAPublicKey).
        /// Public key is sent as length-prefixed raw DER, for compactness and unambiguous format.
        /// </summary>
        Handshake = 0,

        /// <summary>
        /// Broadcasts the complete roster of all currently connected users.
        /// Payload begins with the total user count, followed by each user’s:
        ///  • UserId (GUID)
        ///  • Username (string)
        ///  • PublicKey as length-prefixed DER bytes (PKCS#1 RSAPublicKey)
        /// Uses raw DER bytes for compactness and unambiguous format.
        /// </summary>
        RosterBroadcast = 1,

        /// <summary>
        /// Server acknowledges a successful handshake from the client.
        /// Payload: single-byte ServerPacketOpCode.HandshakeAck (no additional fields).
        /// The client waits for this framed opcode before treating the connection as established.
        /// </summary>
        HandshakeAck = 2,

        /// <summary>
        /// Client requests a peer's public key.
        /// Contains: RequesterUserId; TargetUserId.</summary>
        PublicKeyRequest = 3,

        /// <summary>
        /// Client sends a plain-text chat message.
        /// Contains: SenderUserId; RecipientUserId; MessageText.</summary>
        PlainMessage = 5,

        /// <summary>
        /// Client responds to a key request with its RSA public key.
        /// Contains: ResponderUserId (GUID); 
        /// PublicKeyDer as length-prefixed raw DER bytes (PKCS#1 RSAPublicKey);
        /// RequesterUserId (GUID)
        /// </summary>
        PublicKeyResponse = 6,

        /// <summary>
        /// Client sends an AES session key wrapped with RSA‑OAEP SHA‑256.
        /// Contains: SenderUid; RecipientUid; WrappedAesKey (length‑prefixed).
        /// </summary>
        WrappedAesSessionKey = 7,

        /// <summary>
        /// Server notifies all clients of a user disconnection.
        /// Contains: DisconnectingUserId.</summary>
        DisconnectNotify = 10,

        /// <summary>
        /// Client sends an AES-GCM encrypted chat message.
        /// Contains: SenderUserId (GUID); RecipientUserId (GUID); 
        /// Nonce as length-prefixed raw bytes (12 bytes recommended); 
        /// Tag as length-prefixed raw bytes (16 bytes recommended); 
        /// CipherText as length-prefixed raw bytes (AES-GCM encrypted payload).
        /// </summary>
        EncryptedMessage = 11,

        /// <summary>
        /// Server instructs this client to disconnect.
        /// Contains: TargetUserId.</summary>
        ForceDisconnectClient = 12
    }
}


