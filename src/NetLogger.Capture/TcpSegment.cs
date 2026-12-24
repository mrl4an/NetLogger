using System.Buffers.Binary;
using System.Net;

namespace NetLogger.Capture;

public readonly ref struct TcpSegment
{
    public const int LinkNull = 0, LinkEthernet = 1, LinkRaw = 12, LinkRawIp = 101;

    public IPAddress Source { get; private init; }
    public IPAddress Destination { get; private init; }
    public int SourcePort { get; private init; }
    public int DestinationPort { get; private init; }
    public uint Sequence { get; private init; }
    public bool IsSyn { get; private init; }
    public ReadOnlySpan<byte> Payload { get; private init; }

    public static bool TryParse(ReadOnlySpan<byte> frame, int linkType, out TcpSegment segment)
    {
        segment = default;
        var offset = linkType switch { LinkNull => 4, LinkEthernet => 14, LinkRaw or LinkRawIp => 0, _ => -1 };
        if (offset < 0) return false;
        if (linkType == LinkEthernet && frame.Length > 18 && BinaryPrimitives.ReadUInt16BigEndian(frame[12..]) == 0x8100) offset += 4;
        if (frame.Length < offset + 20) return false;

        var ip = frame[offset..];
        IPAddress source, destination;
        ReadOnlySpan<byte> tcp;
        int ipLength;
        if (ip[0] >> 4 == 4)
        {
            var header = (ip[0] & 0xf) * 4;
            var isLaterFragment = (BinaryPrimitives.ReadUInt16BigEndian(ip[6..]) & 0x1fff) != 0;
            if (ip[9] != 6 || isLaterFragment || header < 20 || ip.Length < header) return false;
            source = new IPAddress(ip.Slice(12, 4));
            destination = new IPAddress(ip.Slice(16, 4));
            ipLength = BinaryPrimitives.ReadUInt16BigEndian(ip[2..]) - header;
            tcp = ip[header..];
        }
        else if (ip[0] >> 4 == 6)
        {
            if (ip.Length < 40 || ip[6] != 6) return false;
            source = new IPAddress(ip.Slice(8, 16));
            destination = new IPAddress(ip.Slice(24, 16));
            ipLength = BinaryPrimitives.ReadUInt16BigEndian(ip[4..]);
            tcp = ip[40..];
        }
        else return false;

        // Длина 0 встречается у крупных пакетов с аппаратной сегментацией; иначе отрезаем заполнение Ethernet.
        if (ipLength > 0 && ipLength < tcp.Length) tcp = tcp[..ipLength];
        if (tcp.Length < 20) return false;
        var tcpHeader = (tcp[12] >> 4) * 4;
        if (tcpHeader < 20 || tcp.Length < tcpHeader) return false;

        segment = new TcpSegment
        {
            Source = source, Destination = destination,
            SourcePort = BinaryPrimitives.ReadUInt16BigEndian(tcp),
            DestinationPort = BinaryPrimitives.ReadUInt16BigEndian(tcp[2..]),
            Sequence = BinaryPrimitives.ReadUInt32BigEndian(tcp[4..]),
            IsSyn = (tcp[13] & 0x02) != 0,
            Payload = tcp[tcpHeader..]
        };
        return true;
    }
}
