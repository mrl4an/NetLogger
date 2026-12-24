using System.ComponentModel;
using NetLogger.Core;

namespace NetLogger.App.ViewModels;

public sealed class ConnectionRow(ConnectionRecord record, bool isTrusted) : INotifyPropertyChanged
{
    private static readonly PropertyChangedEventArgs AllProperties = new(string.Empty);

    public event PropertyChangedEventHandler? PropertyChanged;

    public ConnectionRecord Record { get; private set; } = record;
    public bool IsTrusted { get; private set; } = isTrusted;

    public DateTime StartedAt => Record.StartedAt.LocalDateTime;
    public string Process => Record.ProcessName;
    public string ProcessHint => $"{Record.ProcessPath ?? Record.ProcessName}\nPID {Record.ProcessId}";
    public string? Domain => Record.Domain;
    public string? DomainHint => Record.DomainSource switch
    {
        DomainSource.Sni => "Имя из TLS (SNI)",
        DomainSource.Dns => "Имя из DNS-запроса",
        _ => null
    };
    public string RemoteAddress => Record.RemoteAddress;
    public int RemotePort => Record.RemotePort;
    public int LocalPort => Record.LocalPort;
    public string Protocol => Record.Protocol == TransportProtocol.Tcp ? "TCP" : "UDP";
    public string Direction => Record.Direction switch
    {
        ConnectionDirection.Outbound => "Исходящее", ConnectionDirection.Inbound => "Входящее", _ => ""
    };
    public string? Security => Record.Security;
    public long Sent => Record.BytesSent;
    public long Received => Record.BytesReceived;
    public string SentText => FormatBytes(Sent);
    public string ReceivedText => FormatBytes(Received);
    public string? Issuer => Record.Certificate?.Issuer;

    /// <summary>Доверенные при сортировке идут последними, но собственная оценка у них сохраняется.</summary>
    public int RiskOrder => IsTrusted ? -1 : Record.RiskScore;
    public RiskLevel RiskLevel => IsTrusted ? RiskLevel.Low : Risk.Level(Record.RiskScore);
    public string RiskText => IsTrusted ? "Доверено" : RiskLevel switch
    {
        RiskLevel.High => $"Высокий, {Record.RiskScore}",
        RiskLevel.Attention => $"Внимание, {Record.RiskScore}",
        _ => Record.RiskScore == 0 ? "" : $"Низкий, {Record.RiskScore}"
    };

    public string Details
    {
        get
        {
            var reasons = Risk.Describe(Record.AllRiskFlags).ToList();
            var risk = reasons.Count == 0 ? "подозрительных признаков нет" : string.Join(", ", reasons);
            if (IsTrusted) risk = $"в вайтлисте; {risk}";
            return $"Программа: {Record.ProcessPath ?? Record.ProcessName}, PID {Record.ProcessId}\nОценка {Record.RiskScore}: {risk}\n{CertificateText}";
        }
    }

    private string CertificateText => Record.Certificate switch
    {
        null => "Сертификат: не проверялся",
        { Issuer: null } c => $"Сертификат: не получен ({c.Error})",
        var c => $"Сертификат: {c.Issuer}, действует с {c.NotBefore?.LocalDateTime:dd.MM.yyyy} по {c.NotAfter?.LocalDateTime:dd.MM.yyyy}" +
                 (c.Error is null ? "" : $" ({c.Error})")
    };

    public string State => Record.IsClosed ? "" : "активно";

    public void Update(ConnectionRecord value, bool isTrusted)
    {
        Record = value;
        IsTrusted = isTrusted;
        PropertyChanged?.Invoke(this, AllProperties);
    }

    public static string FormatBytes(long bytes) => bytes switch
    {
        < 1024 => $"{bytes} Б",
        < 1024 * 1024 => $"{bytes / 1024.0:0.#} КБ",
        < 1024L * 1024 * 1024 => $"{bytes / 1048576.0:0.#} МБ",
        _ => $"{bytes / 1073741824.0:0.##} ГБ"
    };
}

/// <summary>Пункт списка периодов; Session равен null для пункта «Все периоды».</summary>
public sealed record SessionItem(CaptureSession? Session, bool IsCurrent)
{
    public override string ToString()
    {
        if (Session is null) return "Все периоды";
        var start = Session.StartedAt.LocalDateTime;
        if (IsCurrent) return $"{start:dd.MM.yyyy HH:mm} – идёт запись";
        var end = Session.EndedAt?.LocalDateTime ?? start;
        var endText = end.Date == start.Date ? $"{end:HH:mm}" : $"{end:dd.MM.yyyy HH:mm}";
        return $"{start:dd.MM.yyyy HH:mm} – {endText} ({Session.ConnectionCount:N0})";
    }
}
