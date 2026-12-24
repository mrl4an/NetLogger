namespace NetLogger.Core;

/// <summary>Результат проверки сертификата сервера. Issuer равен null, если получить сертификат не удалось.</summary>
public sealed record CertificateInfo
{
    public static readonly TimeSpan FreshAge = TimeSpan.FromDays(14);

    public required string Host { get; init; }
    public required int Port { get; init; }
    public required DateTimeOffset CheckedAt { get; init; }
    public string? Issuer { get; init; }
    public DateTimeOffset? NotBefore { get; init; }
    public DateTimeOffset? NotAfter { get; init; }

    /// <summary>Причина, по которой сертификат недействителен или не получен.</summary>
    public string? Error { get; init; }
    public RiskFlags RiskFlags { get; init; }

    public static CertificateInfo Failed(string host, int port, DateTimeOffset now, string error) =>
        new() { Host = host, Port = port, CheckedAt = now, Error = error };

    public static CertificateInfo Received(string host, int port, DateTimeOffset now, string issuer,
        DateTimeOffset notBefore, DateTimeOffset notAfter, string? validationError)
    {
        var flags = RiskFlags.None;
        if (issuer.Contains("Let's Encrypt", StringComparison.OrdinalIgnoreCase)) flags |= RiskFlags.LetsEncrypt;
        if (now - notBefore < FreshAge) flags |= RiskFlags.FreshCertificate;
        if (validationError is not null) flags |= RiskFlags.InvalidCertificate;
        return new CertificateInfo
        {
            Host = host, Port = port, CheckedAt = now, Issuer = issuer, NotBefore = notBefore, NotAfter = notAfter,
            Error = validationError, RiskFlags = flags
        };
    }
}

public interface ICertificateProbe
{
    /// <summary>Сетевые ошибки возвращаются в CertificateInfo.Error, а не исключением.</summary>
    Task<CertificateInfo> CheckAsync(string host, string address, int port, CancellationToken ct);
}
