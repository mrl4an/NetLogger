using System.Net;
using System.Net.Security;
using NetLogger.Core;

namespace NetLogger.Tests;

internal static class TestData
{
    public static readonly DateTimeOffset T0 = new(2026, 1, 10, 12, 0, 0, TimeSpan.Zero);

    public static FlowKey Key(int localPort = 50000, string remote = "93.184.216.34", int remotePort = 443,
        TransportProtocol protocol = TransportProtocol.Tcp) =>
        new(protocol, IPAddress.Parse("192.168.1.2"), localPort, IPAddress.Parse(remote), remotePort);

    public static ConnectionRecord Record(long session, long seq, Func<ConnectionRecord, ConnectionRecord>? change = null)
    {
        var r = new ConnectionRecord
        {
            SessionId = session, Sequence = seq, StartedAt = T0.AddSeconds(seq), LastSeenAt = T0.AddSeconds(seq + 1),
            ProcessId = 10, ProcessName = "app.exe", Protocol = TransportProtocol.Tcp,
            LocalAddress = "192.168.1.2", LocalPort = 50000, RemoteAddress = "1.2.3.4", RemotePort = 443
        };
        return change?.Invoke(r) ?? r;
    }

    /// <summary>Настоящий ClientHello, сформированный системной реализацией TLS.</summary>
    public static byte[] ClientHello(string host)
    {
        var stream = new RecordingStream();
        using var ssl = new SslStream(stream);
        try { ssl.AuthenticateAsClient(host); }
        catch (Exception) { /* собеседника нет, нужен только первый пакет */ }
        return stream.Written.ToArray();
    }

    private sealed class RecordingStream : MemoryStream
    {
        public List<byte> Written { get; } = [];
        public override void Write(ReadOnlySpan<byte> buffer) => Written.AddRange(buffer);
        public override void Write(byte[] buffer, int offset, int count) => Written.AddRange(buffer.AsSpan(offset, count));
        public override int Read(Span<byte> buffer) => 0;
        public override int Read(byte[] buffer, int offset, int count) => 0;
    }
}

internal sealed class FakeProcesses : IProcessResolver
{
    public ProcessDetails Resolve(int processId) => new($"p{processId}.exe", null);
}

internal sealed class FakeSignatures(bool? signed = true) : ISignatureVerifier
{
    public bool? IsSigned(string path) => signed;
}

internal sealed class RecordingSink : INetworkEventSink
{
    public List<NetworkEvent> Events { get; } = [];
    public void Publish(NetworkEvent networkEvent) => Events.Add(networkEvent);
}
