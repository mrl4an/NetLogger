using System.Globalization;
using System.IO;
using System.Text;
using NetLogger.Core;

namespace NetLogger.App.Services;

public static class CsvExporter
{
    private const int PageSize = 5000;

    public static async Task<long> ExportAsync(IConnectionStore store, ConnectionFilter filter, string path)
    {
        // BOM и точка с запятой нужны, чтобы русский Excel открыл файл без настройки импорта.
        await using var writer = new StreamWriter(path, false, new UTF8Encoding(true));
        await writer.WriteLineAsync("Начало;Последняя активность;Процесс;Путь;PID;Протокол;Направление;Домен;Источник домена;" +
                                    "Удалённый адрес;Удалённый порт;Локальный адрес;Локальный порт;Шифрование;Отправлено;Получено;Оценка риска;Причины;Издатель сертификата;Сертификат выдан;Сертификат истекает;Ошибка сертификата");
        long count = 0;
        PageCursor? cursor = null;
        while (await store.QueryAsync(filter, PageSize, cursor) is { Count: > 0 } page)
        {
            foreach (var r in page)
                await writer.WriteLineAsync(string.Join(';', new object?[]
                {
                    Time(r.StartedAt), Time(r.LastSeenAt), r.ProcessName, r.ProcessPath, r.ProcessId, r.Protocol, r.Direction,
                    r.Domain, r.DomainSource, r.RemoteAddress, r.RemotePort, r.LocalAddress, r.LocalPort, r.Security,
                    r.BytesSent, r.BytesReceived, r.RiskScore, string.Join(", ", Risk.Describe(r.AllRiskFlags)),
                    r.Certificate?.Issuer, Date(r.Certificate?.NotBefore), Date(r.Certificate?.NotAfter), r.Certificate?.Error
                }.Select(Escape)));
            count += page.Count;
            cursor = PageCursor.After(page[^1]);
        }
        return count;
    }

    private static string Time(DateTimeOffset t) => t.LocalDateTime.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    private static string? Date(DateTimeOffset? t) => t is { } value ? Time(value) : null;

    private static string Escape(object? value)
    {
        var text = Convert.ToString(value, CultureInfo.InvariantCulture) ?? "";
        // Имена приходят из сети: не даём таблице выполнить их как формулу.
        if (text.Length > 0 && "=+-@".Contains(text[0])) text = "'" + text;
        return text.AsSpan().IndexOfAny(";\"\r\n") >= 0 ? $"\"{text.Replace("\"", "\"\"")}\"" : text;
    }
}
