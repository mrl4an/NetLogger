using System.Net;

namespace NetLogger.Core;

public enum TransportProtocol { Tcp = 6, Udp = 17 }

public enum ConnectionDirection { Unknown = 0, Outbound = 1, Inbound = 2 }

public enum DomainSource { None = 0, Dns = 1, Sni = 2 }

/// <summary>Один сетевой поток. Повторное сохранение с тем же ключом обновляет запись.</summary>
public sealed record ConnectionRecord
{
    public required long SessionId { get; init; }
    public required long Sequence { get; init; }
    public required DateTimeOffset StartedAt { get; init; }
    public required DateTimeOffset LastSeenAt { get; init; }
    public bool IsClosed { get; init; }
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public string? ProcessPath { get; init; }
    public required TransportProtocol Protocol { get; init; }
    public ConnectionDirection Direction { get; init; }
    public required string LocalAddress { get; init; }
    public required int LocalPort { get; init; }
    public required string RemoteAddress { get; init; }
    public required int RemotePort { get; init; }
    public string? Domain { get; init; }
    public DomainSource DomainSource { get; init; }

    /// <summary>"TLS 1.3", "TLS", "QUIC" и т. п.; null, если шифрование не замечено.</summary>
    public string? Security { get; init; }
    public long BytesSent { get; init; }
    public long BytesReceived { get; init; }

    /// <summary>Признаки самого соединения, без учёта сертификата.</summary>
    public RiskFlags RiskFlags { get; init; }

    /// <summary>Известный сертификат узла; хранится отдельно от соединений.</summary>
    public CertificateInfo? Certificate { get; init; }

    public RiskFlags AllRiskFlags => RiskFlags | (Certificate?.RiskFlags ?? RiskFlags.None);
    public int RiskScore => Risk.Score(AllRiskFlags);
}

/// <summary>Непрерывный период записи от старта до паузы.</summary>
public sealed record CaptureSession(long Id, DateTimeOffset StartedAt, DateTimeOffset? EndedAt, long ConnectionCount);

public readonly record struct FlowKey
{
    public FlowKey(TransportProtocol protocol, IPAddress local, int localPort, IPAddress remote, int remotePort)
    {
        Protocol = protocol;
        Local = Normalize(local);
        LocalPort = localPort;
        Remote = Normalize(remote);
        RemotePort = remotePort;
    }

    public TransportProtocol Protocol { get; }
    public IPAddress Local { get; }
    public int LocalPort { get; }
    public IPAddress Remote { get; }
    public int RemotePort { get; }

    /// <summary>Убирает IPv4-mapped форму и scope id, чтобы ключи ETW и Npcap совпадали.</summary>
    public static IPAddress Normalize(IPAddress address)
    {
        if (address.IsIPv4MappedToIPv6) return address.MapToIPv4();
        return address.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 && address.ScopeId != 0
            ? new IPAddress(address.GetAddressBytes())
            : address;
    }
}
