/// <file>PacketBuilder.cs</file>
/// <author>Laurent Barraud</author>
/// <version>1.1.1</version>
/// <date>December 16th 2026</date>

using System;
using System.Text;

namespace ChatProtocol.Net.IO
{
    /// <summary>
    /// Builds protocol-compliant packet bodies.
    /// Accumulates fields into an internal MemoryStream and exposes the raw payload bytes.
    /// </summary>
    public sealed class PacketBuilder
    {
        private readonly MemoryStream _buffer;

        /// <summary>
        /// Creates a new PacketBuilder with an empty internal buffer.
        /// </summary>
        public PacketBuilder()
        {
            _buffer = new MemoryStream();
        }

        /// <summary>
        /// Returns a copy of the current packet body bytes (no framing).
        /// Caller may mutate the returned array without affecting the builder.
        /// </summary>
        public byte[] GetPacketBytes()
        {
            return _buffer.ToArray();
        }

        /// <summary>
        /// Appends the given opcode byte to the packet body.
        /// </summary>
        /// <param name="opcode">Single-byte opcode.</param>
        public void WriteOpCode(byte opcode)
        {
            _buffer.WriteByte(opcode);
        }

        /// <summary>
        /// Appends a 16-byte GUID (UUID) in raw binary format to the packet body.
        /// </summary>
        /// <param name="uid">GUID to write.</param>
        public void WriteUid(Guid uid)
        {
            var bytes = uid.ToByteArray();
            _buffer.Write(bytes, 0, bytes.Length);
        }

        /// <summary>
        /// Appends a length-prefixed UTF-8 string to the packet body.
        /// Length is written as a 4-byte big-endian integer (network order).
        /// </summary>
        /// <param name="value">String to serialize; non-null expected.</param>
        public void WriteString(string value)
        {
            if (value == null)
            {
                throw new ArgumentNullException(nameof(value));
            }

            var encoded = Encoding.UTF8.GetBytes(value);
            WriteBytesWithLength(encoded);
        }

        /// <summary>
        /// Appends a length-prefixed raw byte array to the packet body.
        /// Length is written as a 4-byte big-endian integer (network order).
        /// Accepts null to write a zero length prefix.
        /// </summary>
        /// <param name="data">Byte array to serialize, or null to indicate zero length.</param>
        public void WriteBytesWithLength(byte[]? data)
        {
            int lengthToWrite = data?.Length ?? 0;

            // Writes length prefix explicitly in big-endian
            byte[] lengthPrefix = new byte[4];
            lengthPrefix[0] = (byte)(lengthToWrite >> 24);
            lengthPrefix[1] = (byte)(lengthToWrite >> 16);
            lengthPrefix[2] = (byte)(lengthToWrite >> 8);
            lengthPrefix[3] = (byte)lengthToWrite;
            _buffer.Write(lengthPrefix, 0, 4);

            if (lengthToWrite > 0)
            {
                _buffer.Write(data!, 0, lengthToWrite);
            }
        }

        public void WriteInt32NetworkOrder(int value)
        {
            byte[] intBytes = new byte[4];
            intBytes[0] = (byte)(value >> 24);
            intBytes[1] = (byte)(value >> 16);
            intBytes[2] = (byte)(value >> 8);
            intBytes[3] = (byte)value;
            _buffer.Write(intBytes, 0, 4);
        }

    }
}

