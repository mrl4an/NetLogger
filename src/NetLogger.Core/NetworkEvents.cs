using System.Net;

namespace NetLogger.Core;

public enum FlowEventKind { Connect, Accept, Data, Disconnect }

public abstract record NetworkEvent(DateTimeOffset Time);

public sealed record FlowEvent(
    DateTimeOffset Time, FlowEventKind Kind, FlowKey Key, int ProcessId, long Sent = 0, long Received = 0)
    : NetworkEvent(Time);

public sealed record DnsResolvedEvent(
    DateTimeOffset Time, int ProcessId, string Name, IReadOnlyList<IPAddress> Addresses) : NetworkEvent(Time);

public sealed record TlsClientHelloEvent(DateTimeOffset Time, FlowKey Key, string? ServerName) : NetworkEvent(Time);

public sealed record TlsServerHelloEvent(DateTimeOffset Time, FlowKey Key, string Version) : NetworkEvent(Time);
