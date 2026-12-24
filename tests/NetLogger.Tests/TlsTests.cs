using System.Buffers.Binary;
using System.Net;
using NetLogger.Capture;
using NetLogger.Core;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public class TlsTests
{
    private readonly RecordingSink _sink = new();
    private readonly TlsFlowInspector _inspector;

    public TlsTests() => _inspector = new TlsFlowInspector(_sink);

    [Fact]
    public void Reads_server_name_from_real_client_hello()
    {
        Assert.True(TlsHelloParser.TryParseClientHello(ClientHello("www.example.com"), out var name));
        Assert.Equal("www.example.com", name);
    }

    [Fact]
    public void Never_throws_on_truncated_or_corrupted_input()
    {
        var hello = ClientHello("www.example.com");
        for (var i = 0; i < hello.Length; i++)
            Assert.False(TlsHelloParser.TryParseClientHello(hello.AsSpan(0, i), out _));

        var random = new Random(1);
        for (var i = 0; i < 20_000; i++)
        {
            var copy = (byte[])hello.Clone();
            for (var j = 0; j < 4; j++) copy[random.Next(copy.Length)] = (byte)random.Next(256);
            TlsHelloParser.TryParseClientHello(copy, out _);
            copy[5] = 2;
            TlsHelloParser.ParseServerHelloVersion(copy);
        }
    }

    [Fact]
    public void Reads_hello_split_into_several_tls_records()
    {
        var hello = ClientHello("www.example.com");
        var body = hello.AsSpan(5, BinaryPrimitives.ReadUInt16BigEndian(hello.AsSpan(3)));
        byte[] split = [.. RecordOf(body[..40]), .. RecordOf(body[40..])];
        Assert.True(TlsHelloParser.TryParseClientHello(split, out var name));
        Assert.Equal("www.example.com", name);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Assembles_segments_in_any_order(bool reversed)
    {
        var hello = ClientHello("www.example.com");
        const uint start = uint.MaxValue - 50; // номер последовательности переполняется внутри сообщения
        Outbound(start - 1, [], syn: true);
        var parts = new[] { (start, hello[..90]), (unchecked(start + 90), hello[90..]) };
        foreach (var (seq, data) in reversed ? parts.Reverse() : parts) Outbound(seq, data);
        Assert.Equal("www.example.com", Assert.IsType<TlsClientHelloEvent>(Assert.Single(_sink.Events)).ServerName);
    }

    [Fact]
    public void Publishes_real_name_after_decoy_with_same_sequence()
    {
        Outbound(1000, ClientHello("decoy.example"));
        Outbound(1000, ClientHello("www.example.com"));
        Assert.Equal(["decoy.example", "www.example.com"],
            _sink.Events.Cast<TlsClientHelloEvent>().Select(e => e.ServerName));
    }

    [Theory]
    [InlineData(new byte[] { }, "TLS 1.2")]
    [InlineData(new byte[] { 0, 6, 0, 43, 0, 2, 3, 4 }, "TLS 1.3")]
    public void Reads_negotiated_version(byte[] extensions, string expected)
    {
        byte[] body = [3, 3, .. new byte[32], 0, 0x13, 0x01, 0, .. extensions];
        var record = RecordOf([2, 0, 0, (byte)body.Length, .. body]);
        Assert.True(TcpSegment.TryParse(Frame("93.184.216.34", 443, "192.168.1.2", 50000, 1, record), TcpSegment.LinkEthernet, out var s));
        _inspector.OnInbound(s, T0);
        var e = Assert.IsType<TlsServerHelloEvent>(Assert.Single(_sink.Events));
        Assert.Equal((expected, Key()), (e.Version, e.Key));
    }

    [Fact]
    public void Dns_results_skip_aliases() =>
        Assert.Equal([IPAddress.Parse("::ffff:1.2.3.4"), IPAddress.Parse("2606::1")],
            DnsResults.Parse("type:  5 cdn.example.net;::ffff:1.2.3.4;2606::1;"));

    private void Outbound(uint seq, byte[] payload, bool syn = false)
    {
        Assert.True(TcpSegment.TryParse(Frame("192.168.1.2", 50000, "93.184.216.34", 443, seq, payload, syn),
            TcpSegment.LinkEthernet, out var s));
        _inspector.OnOutbound(s, T0);
    }

    private static byte[] RecordOf(ReadOnlySpan<byte> body) =>
        [0x16, 3, 1, (byte)(body.Length >> 8), (byte)body.Length, .. body];

    private static byte[] Frame(string src, int sport, string dst, int dport, uint seq, byte[] payload, bool syn = false)
    {
        var f = new byte[54 + payload.Length + 6]; // 6 байт заполнения Ethernet
        f[12] = 8;
        f[14] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(f.AsSpan(16), (ushort)(40 + payload.Length));
        f[23] = 6;
        IPAddress.Parse(src).GetAddressBytes().CopyTo(f, 26);
        IPAddress.Parse(dst).GetAddressBytes().CopyTo(f, 30);
        BinaryPrimitives.WriteUInt16BigEndian(f.AsSpan(34), (ushort)sport);
        BinaryPrimitives.WriteUInt16BigEndian(f.AsSpan(36), (ushort)dport);
        BinaryPrimitives.WriteUInt32BigEndian(f.AsSpan(38), seq);
        f[46] = 0x50;
        f[47] = (byte)(syn ? 2 : 0x10);
        payload.CopyTo(f, 54);
        return f;
    }
}
