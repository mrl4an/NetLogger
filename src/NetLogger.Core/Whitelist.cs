namespace NetLogger.Core;

public enum WhitelistKind { Domain, Program, Issuer }

/// <summary>Правило доверия. Pattern всегда в нижнем регистре, создавать правило нужно через TryCreate.</summary>
public sealed record WhitelistRule(WhitelistKind Kind, string Pattern)
{
    public static WhitelistRule? TryCreate(WhitelistKind kind, string? input)
    {
        var pattern = (input ?? "").Trim().ToLowerInvariant();
        if (kind == WhitelistKind.Domain)
        {
            if (pattern.StartsWith("*.", StringComparison.Ordinal)) pattern = pattern[2..];
            pattern = pattern.Trim('.');
            // Правило «com» или «*» отключило бы контроль почти целиком.
            if (!pattern.Contains('.') || pattern.Any(c => !char.IsLetterOrDigit(c) && c is not ('.' or '-' or '_'))) return null;
        }
        return pattern.Length == 0 ? null : new WhitelistRule(kind, pattern);
    }

    public bool Matches(ConnectionRecord r) => Kind switch
    {
        // Домен включает поддомены.
        WhitelistKind.Domain => r.Domain is { } d && (d == Pattern || d.EndsWith("." + Pattern, StringComparison.Ordinal)),
        // Полный путь точнее имени: имя может взять себе любая программа.
        WhitelistKind.Program => (IsPath ? r.ProcessPath : r.ProcessName)?.ToLowerInvariant() == Pattern,
        // Доверие издателю не распространяется на сертификаты, не прошедшие проверку.
        _ => r.Certificate is { Issuer: { } issuer } c && !c.RiskFlags.HasFlag(RiskFlags.InvalidCertificate)
             && issuer.ToLowerInvariant() == Pattern
    };

    public bool IsPath => Pattern.Contains('\\');
}
