using System.Net;

namespace NetLogger.Capture;

public static class DnsResults
{
    /// <summary>Достаёт адреса из строки вида "type:  5 cdn.example.net;::ffff:1.2.3.4;".</summary>
    public static IReadOnlyList<IPAddress> Parse(string? results)
    {
        var addresses = new List<IPAddress>();
        foreach (var part in (results ?? "").Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (!part.StartsWith("type:", StringComparison.Ordinal) && IPAddress.TryParse(part, out var address))
                addresses.Add(address);
        return addresses;
    }
}
