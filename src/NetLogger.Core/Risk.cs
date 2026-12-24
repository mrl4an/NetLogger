using System.Net;
using System.Net.Sockets;

namespace NetLogger.Core;

/// <summary>Признаки, из которых складывается оценка. Значения хранятся в базе, менять их нельзя.</summary>
[Flags]
public enum RiskFlags
{
    None = 0,
    NoDomain = 1,
    UnusualPort = 2,
    TemporaryFolder = 4,
    UnsignedProgram = 8,
    ObsoleteTls = 16,
    LetsEncrypt = 256,
    FreshCertificate = 512,
    InvalidCertificate = 1024
}

public enum RiskLevel { Low, Attention, High }

public static class Risk
{
    public const int AttentionScore = 30;
    public const int HighScore = 50;

    private static readonly (RiskFlags Flag, int Weight, string Text)[] Rules =
    [
        (RiskFlags.NoDomain, 25, "подключение к IP без известного домена"),
        (RiskFlags.UnusualPort, 15, "нестандартный порт"),
        (RiskFlags.TemporaryFolder, 25, "программа запущена из временной папки или загрузок"),
        (RiskFlags.UnsignedProgram, 20, "у программы нет действительной цифровой подписи"),
        (RiskFlags.ObsoleteTls, 20, "устаревшая версия TLS"),
        (RiskFlags.LetsEncrypt, 10, "сертификат Let's Encrypt"),
        (RiskFlags.FreshCertificate, 10, "сертификат выпущен меньше двух недель назад"),
        (RiskFlags.InvalidCertificate, 40, "сертификат не прошёл проверку")
    ];

    public static int Score(RiskFlags flags) => Rules.Where(r => flags.HasFlag(r.Flag)).Sum(r => r.Weight);

    public static RiskLevel Level(int score) =>
        score >= HighScore ? RiskLevel.High : score >= AttentionScore ? RiskLevel.Attention : RiskLevel.Low;

    public static IEnumerable<string> Describe(RiskFlags flags) =>
        Rules.Where(r => flags.HasFlag(r.Flag)).Select(r => $"{r.Text} (+{r.Weight})");
}

public interface ISignatureVerifier
{
    /// <summary>null, если проверить файл не удалось.</summary>
    bool? IsSigned(string path);
}

/// <summary>Оценивает само соединение. Признаки сертификата добавляются отдельно, когда он получен.</summary>
public sealed class RiskAssessor(ISignatureVerifier signatures)
{
    private static readonly HashSet<int> UsualPorts =
        [21, 22, 25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 995, 3478, 5222, 5223, 5228];

    private static readonly string[] TemporaryFolders =
    [
        Path.GetTempPath(),
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp") + Path.DirectorySeparatorChar,
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads") + Path.DirectorySeparatorChar
    ];

    public ConnectionRecord Assess(ConnectionRecord r) => r with { RiskFlags = Evaluate(r) };

    private RiskFlags Evaluate(ConnectionRecord r)
    {
        // Локальная сеть и входящие подключения живут по другим правилам и дали бы ложные срабатывания.
        if (r.Direction == ConnectionDirection.Inbound || !Addresses.IsPublic(IPAddress.Parse(r.RemoteAddress)))
            return RiskFlags.None;

        var flags = RiskFlags.None;
        // Для UDP и уже открытых соединений отсутствие домена обычно: P2P, игры, старт записи.
        if (r is { Protocol: TransportProtocol.Tcp, Direction: ConnectionDirection.Outbound })
        {
            if (r.Domain is null) flags |= RiskFlags.NoDomain;
            if (!UsualPorts.Contains(r.RemotePort)) flags |= RiskFlags.UnusualPort;
        }
        if (r.Security is "SSL 3.0" or "TLS 1.0" or "TLS 1.1") flags |= RiskFlags.ObsoleteTls;
        if (r.ProcessPath is { } path)
        {
            if (TemporaryFolders.Any(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase))) flags |= RiskFlags.TemporaryFolder;
            if (signatures.IsSigned(path) == false) flags |= RiskFlags.UnsignedProgram;
        }
        return flags;
    }
}

public static class Addresses
{
    public static bool IsPublic(IPAddress address)
    {
        if (IPAddress.IsLoopback(address)) return false;
        if (address.IsIPv4MappedToIPv6) address = address.MapToIPv4();
        var b = address.GetAddressBytes();
        if (address.AddressFamily == AddressFamily.InterNetworkV6)
            return !address.IsIPv6LinkLocal && !address.IsIPv6Multicast && (b[0] & 0xfe) != 0xfc && !address.Equals(IPAddress.IPv6Any);
        return b[0] is not (0 or 10 or 127) && b[0] < 224 &&
               !(b[0] == 172 && b[1] is >= 16 and < 32) && !(b[0] == 192 && b[1] == 168) &&
               !(b[0] == 169 && b[1] == 254) && !(b[0] == 100 && b[1] is >= 64 and < 128) &&
               !(b[0] == 198 && b[1] is (18 or 19));
    }
}
