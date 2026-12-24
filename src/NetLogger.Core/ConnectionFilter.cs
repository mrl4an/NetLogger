namespace NetLogger.Core;

public enum SecurityFilter { Any, Encrypted, NotEncrypted }

public enum CertificateFilter { Any, LetsEncrypt, NotLetsEncrypt, Invalid, Unknown }

public sealed record PortRange(int From, int To);

/// <summary>
/// Условия отбора. Matches применяется к живым данным, SQL-вариант в хранилище должен давать тот же результат.
/// </summary>
public sealed record ConnectionFilter
{
    public static readonly ConnectionFilter Empty = new();

    /// <summary>Подстрока в домене, имени или пути процесса, удалённом адресе либо издателе сертификата.</summary>
    public string? Text { get; init; }

    /// <summary>Диапазоны, хотя бы в один из которых входит удалённый или локальный порт.</summary>
    public IReadOnlyList<PortRange> Ports { get; init; } = [];
    public TransportProtocol? Protocol { get; init; }
    public SecurityFilter Security { get; init; }
    public bool OnlyWithoutDomain { get; init; }
    public CertificateFilter Certificate { get; init; }

    /// <summary>Минимальная оценка риска; 0 не ограничивает.</summary>
    public int MinRisk { get; init; }

    /// <summary>Скрыть всё, что подходит хотя бы под одно правило.</summary>
    public IReadOnlyList<WhitelistRule> Exclude { get; init; } = [];
    public long? SessionId { get; init; }
    public DateTimeOffset? From { get; init; }

    /// <summary>Верхняя граница, не включается.</summary>
    public DateTimeOffset? To { get; init; }

    public bool Matches(ConnectionRecord r)
    {
        if (SessionId is { } session && r.SessionId != session) return false;
        if (From is { } from && r.StartedAt < from) return false;
        if (To is { } to && r.StartedAt >= to) return false;
        if (Protocol is { } protocol && r.Protocol != protocol) return false;
        if (Security == SecurityFilter.Encrypted && r.Security is null) return false;
        if (Security == SecurityFilter.NotEncrypted && r.Security is not null) return false;
        if (OnlyWithoutDomain && r.Domain is not null) return false;
        if (!MatchesCertificate(r.Certificate)) return false;
        if (MinRisk > 0 && r.RiskScore < MinRisk) return false;
        if (Exclude.Any(rule => rule.Matches(r))) return false;
        if (Ports.Count > 0 && !Ports.Any(p =>
                (r.RemotePort >= p.From && r.RemotePort <= p.To) || (r.LocalPort >= p.From && r.LocalPort <= p.To)))
            return false;
        if (string.IsNullOrWhiteSpace(Text)) return true;

        var text = Text.Trim();
        return Contains(r.Domain) || Contains(r.ProcessName) || Contains(r.ProcessPath) || Contains(r.RemoteAddress) ||
               Contains(r.Certificate?.Issuer);

        bool Contains(string? value) =>
            value is not null && value.ToLowerInvariant().Contains(text.ToLowerInvariant(), StringComparison.Ordinal);
    }

    private bool MatchesCertificate(CertificateInfo? c) => Certificate switch
    {
        CertificateFilter.LetsEncrypt => c is not null && c.RiskFlags.HasFlag(RiskFlags.LetsEncrypt),
        CertificateFilter.NotLetsEncrypt => c?.Issuer is not null && !c.RiskFlags.HasFlag(RiskFlags.LetsEncrypt),
        CertificateFilter.Invalid => c is not null && c.RiskFlags.HasFlag(RiskFlags.InvalidCertificate),
        CertificateFilter.Unknown => c?.Issuer is null,
        _ => true
    };

    /// <summary>Разбирает строку вида "443, 8000-9000".</summary>
    public static bool TryParsePorts(string? input, out IReadOnlyList<PortRange> ports)
    {
        var result = new List<PortRange>();
        ports = result;
        foreach (var part in (input ?? "").Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries))
        {
            var bounds = part.Split('-');
            if (bounds.Length > 2 || !TryPort(bounds[0], out var from) || !TryPort(bounds[^1], out var to) || from > to)
            {
                ports = [];
                return false;
            }
            result.Add(new PortRange(from, to));
        }
        return true;

        static bool TryPort(string s, out int port) =>
            int.TryParse(s, System.Globalization.NumberStyles.None, null, out port) && port <= 65535;
    }
}
