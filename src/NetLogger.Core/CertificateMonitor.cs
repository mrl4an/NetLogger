using System.Collections.Concurrent;
using System.Threading.Channels;

namespace NetLogger.Core;

/// <summary>Проверяет сертификаты встреченных серверов: каждый узел не чаще раза в сутки, несколько узлов одновременно.</summary>
public sealed class CertificateMonitor : IAsyncDisposable
{
    private const int Workers = 8;
    private const int QueueCapacity = 1000;
    private static readonly TimeSpan Lifetime = TimeSpan.FromDays(1);
    private static readonly TimeSpan RetryAfterFailure = TimeSpan.FromHours(1);

    private readonly IConnectionStore _store;
    private readonly ICertificateProbe _probe;
    private readonly Func<bool> _isActive;
    private readonly ConcurrentDictionary<(string Host, int Port), CertificateInfo> _known = new();
    private readonly Dictionary<(string Host, int Port), Dictionary<(long, long), ConnectionRecord>> _waiting = [];
    private readonly Channel<(string Host, int Port, string Address)> _queue =
        Channel.CreateBounded<(string, int, string)>(QueueCapacity);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _workers;

    /// <param name="isActive">Во время паузы проверки не выполняются: программа не должна сама выходить в сеть.</param>
    public CertificateMonitor(IConnectionStore store, ICertificateProbe probe, Func<bool> isActive)
    {
        _store = store;
        _probe = probe;
        _isActive = isActive;
        _workers = Task.WhenAll(Enumerable.Range(0, Workers).Select(_ => Task.Run(WorkAsync)));
    }

    /// <summary>Результат проверки и соединения, которые его ждали. Вызывается из фонового потока.</summary>
    public event Action<CertificateInfo, IReadOnlyList<ConnectionRecord>>? Checked;

    public async Task LoadAsync(CancellationToken ct = default)
    {
        foreach (var c in await _store.GetCertificatesAsync(ct)) _known[(c.Host, c.Port)] = c;
    }

    /// <summary>Забывает результаты проверок вместе с очисткой базы, чтобы узлы проверились заново.</summary>
    public void Forget() => _known.Clear();

    public ConnectionRecord Enrich(ConnectionRecord r) =>
        r.Domain is { } host && _known.TryGetValue((host, r.RemotePort), out var c) ? r with { Certificate = c } : r;

    /// <summary>Ставит в очередь узлы, сертификат которых неизвестен или устарел.</summary>
    public void Observe(IReadOnlyList<ConnectionRecord> records)
    {
        foreach (var r in records)
        {
            if (r.Domain is not { } host || r.Security is null || r.Direction == ConnectionDirection.Inbound ||
                !Addresses.IsPublic(System.Net.IPAddress.Parse(r.RemoteAddress))) continue;
            var key = (host, r.RemotePort);
            if (_known.TryGetValue(key, out var known) &&
                DateTimeOffset.Now - known.CheckedAt < (known.Issuer is null ? RetryAfterFailure : Lifetime)) continue;

            lock (_waiting)
            {
                if (!_waiting.TryGetValue(key, out var waiting))
                {
                    // При переполнении узел будет поставлен в очередь следующим соединением.
                    if (!_queue.Writer.TryWrite((host, r.RemotePort, r.RemoteAddress))) continue;
                    _waiting[key] = waiting = [];
                }
                waiting[(r.SessionId, r.Sequence)] = r;
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await _workers;
        _stop.Dispose();
    }

    private async Task WorkAsync()
    {
        try
        {
            await foreach (var (host, port, address) in _queue.Reader.ReadAllAsync(_stop.Token))
            {
                CertificateInfo? info = null;
                if (_isActive())
                {
                    info = await _probe.CheckAsync(host, address, port, _stop.Token);
                    _known[(host, port)] = info;
                    // Без сохранения оценка всё равно видна в окне, а узел проверится снова после перезапуска.
                    try { await _store.SaveCertificateAsync(info, _stop.Token); }
                    catch (Exception ex) when (ex is not OperationCanceledException) { }
                }

                List<ConnectionRecord> waiting;
                lock (_waiting)
                {
                    waiting = [.. _waiting[(host, port)].Values];
                    _waiting.Remove((host, port));
                }
                if (info is not null) Checked?.Invoke(info, [.. waiting.Select(r => r with { Certificate = info })]);
            }
        }
        catch (OperationCanceledException) { }
    }
}
