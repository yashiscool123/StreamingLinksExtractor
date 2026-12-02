using System.Buffers.Binary;
using System.Net;

namespace Sle.App.Capture;

/// <summary>
/// IPv4/TCP/UDP packet construction for writing replies back into the TUN device.
/// Checksums are computed properly: the device drops packets with bad checksums.
/// </summary>
internal static class PacketUtil
{
    public const byte FlagFin = 0x01;
    public const byte FlagSyn = 0x02;
    public const byte FlagRst = 0x04;
    public const byte FlagPsh = 0x08;
    public const byte FlagAck = 0x10;

    public static ushort ReadU16(ReadOnlySpan<byte> b, int offset) =>
        BinaryPrimitives.ReadUInt16BigEndian(b.Slice(offset, 2));

    public static uint ReadU32(ReadOnlySpan<byte> b, int offset) =>
        BinaryPrimitives.ReadUInt32BigEndian(b.Slice(offset, 4));

    /// <summary>
    /// The one place a packet's address becomes an <see cref="IPAddress"/>.
    ///
    /// <see cref="ReadU32"/> returns the network-order value a header holds, and the
    /// <see cref="IPAddress(byte[])"/> constructor reads its four bytes in that same order, so the
    /// value is written back big-endian. <see cref="BitConverter.GetBytes(uint)"/> would follow the
    /// machine's own byte order instead and reverse the address: a header naming 10.8.0.2 would be
    /// dialled as 2.0.8.10, which only palindromic addresses survive.
    /// </summary>
    public static IPAddress ToAddress(uint networkOrder)
    {
        Span<byte> bytes = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, networkOrder);
        return new IPAddress(bytes);
    }

    public static void WriteU16(Span<byte> b, int offset, int value) =>
        BinaryPrimitives.WriteUInt16BigEndian(b.Slice(offset, 2), (ushort)value);

    public static void WriteU32(Span<byte> b, int offset, uint value) =>
        BinaryPrimitives.WriteUInt32BigEndian(b.Slice(offset, 4), value);

    public static byte[] BuildTcp(uint srcIp, uint dstIp, int srcPort, int dstPort,
        uint seq, uint ack, byte flags, ReadOnlySpan<byte> payload)
    {
        var total = 40 + payload.Length;
        var packet = new byte[total];

        packet[0] = 0x45;                 // IPv4, 20 byte header
        packet[1] = 0x00;                 // DSCP
        WriteU16(packet, 2, total);       // total length
        WriteU16(packet, 4, 0);           // identification
        WriteU16(packet, 6, 0x4000);      // don't fragment
        packet[8] = 64;                   // TTL
        packet[9] = 6;                    // TCP
        WriteU16(packet, 10, 0);          // header checksum placeholder
        WriteU32(packet, 12, srcIp);
        WriteU32(packet, 16, dstIp);
        WriteU16(packet, 10, Checksum(packet.AsSpan(0, 20)));

        const int t = 20;
        WriteU16(packet, t, srcPort);
        WriteU16(packet, t + 2, dstPort);
        WriteU32(packet, t + 4, seq);
        WriteU32(packet, t + 8, ack);
        packet[t + 12] = 0x50;            // data offset 5, no options
        packet[t + 13] = flags;
        WriteU16(packet, t + 14, 65535);  // window
        WriteU16(packet, t + 16, 0);      // checksum placeholder
        WriteU16(packet, t + 18, 0);      // urgent pointer

        payload.CopyTo(packet.AsSpan(t + 20));
        WriteU16(packet, t + 16, TcpChecksum(srcIp, dstIp, packet.AsSpan(t)));
        return packet;
    }

    public static byte[] BuildUdp(uint srcIp, uint dstIp, int srcPort, int dstPort,
        ReadOnlySpan<byte> payload)
    {
        var total = 28 + payload.Length;
        var packet = new byte[total];

        packet[0] = 0x45;
        WriteU16(packet, 2, total);
        WriteU16(packet, 6, 0x4000);
        packet[8] = 64;
        packet[9] = 17; // UDP
        WriteU32(packet, 12, srcIp);
        WriteU32(packet, 16, dstIp);
        WriteU16(packet, 10, Checksum(packet.AsSpan(0, 20)));

        const int u = 20;
        WriteU16(packet, u, srcPort);
        WriteU16(packet, u + 2, dstPort);
        WriteU16(packet, u + 4, 8 + payload.Length);
        WriteU16(packet, u + 6, 0);
        payload.CopyTo(packet.AsSpan(u + 8));
        WriteU16(packet, u + 6, UdpChecksum(srcIp, dstIp, packet.AsSpan(u), payload.Length));
        return packet;
    }

    private static ushort Checksum(ReadOnlySpan<byte> data)
    {
        long sum = 0;
        for (var i = 0; i + 1 < data.Length; i += 2)
            sum += (data[i] << 8) | data[i + 1];
        if ((data.Length & 1) != 0)
            sum += data[^1] << 8;

        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);

        return (ushort)~sum;
    }

    private static ushort TcpChecksum(uint srcIp, uint dstIp, ReadOnlySpan<byte> segment)
    {
        long sum = 0;
        sum += (srcIp >> 16) & 0xFFFF;
        sum += srcIp & 0xFFFF;
        sum += (dstIp >> 16) & 0xFFFF;
        sum += dstIp & 0xFFFF;
        sum += 6;                      // protocol
        sum += segment.Length;         // TCP length

        for (var i = 0; i + 1 < segment.Length; i += 2)
            sum += (segment[i] << 8) | segment[i + 1];
        if ((segment.Length & 1) != 0)
            sum += segment[^1] << 8;

        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);

        return (ushort)~sum;
    }

    private static ushort UdpChecksum(uint srcIp, uint dstIp, ReadOnlySpan<byte> segment, int payloadLength)
    {
        var length = 8 + payloadLength;
        long sum = 0;
        sum += (srcIp >> 16) & 0xFFFF;
        sum += srcIp & 0xFFFF;
        sum += (dstIp >> 16) & 0xFFFF;
        sum += dstIp & 0xFFFF;
        sum += 17;
        sum += length;

        for (var i = 0; i + 1 < length; i += 2)
            sum += (segment[i] << 8) | segment[i + 1];
        if ((length & 1) != 0)
            sum += segment[^1] << 8;

        while ((sum >> 16) != 0)
            sum = (sum & 0xFFFF) + (sum >> 16);

        var checksum = (ushort)~sum;
        return checksum == 0 ? (ushort)0xFFFF : checksum;
    }
}
