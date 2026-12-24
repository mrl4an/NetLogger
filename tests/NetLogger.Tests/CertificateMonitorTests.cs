using NetLogger.Core;
using NetLogger.Storage;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public sealed class CertificateMonitorTests : IAsyncLifetime
{
    private readonly string _directory = Directory.CreateTempSubdirectory("netlogger-test").FullName;
    private readonly FakeProbe _probe = new();
    private readonly TaskCompletionSource<IReadOnlyList<ConnectionRecord>> _checked = new();
    private SqliteConnectionStore _store = null!;

    public async Task InitializeAsync()
    {
        _store = new SqliteConnectionStore(Path.Combine(_directory, "test.db"));
        await _store.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        await _store.DisposeAsync();
        Directory.Delete(_directory, true);
    }

    [Fact]
    public async Task Host_is_checked_once_and_result_reaches_all_waiting_records()
    {
        await using (var monitor = Create(active: true))
        {
            monitor.Observe([Tls(1), Tls(2), Tls(1) with { BytesSent = 9 }]);
            _probe.Gate.SetResult();
            var records = await _checked.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.Equal([1L, 2L], records.Select(r => r.Sequence).Order());
            Assert.Equal(9, records.Single(r => r.Sequence == 1).BytesSent);
            Assert.All(records, r => Assert.Equal("Let's Encrypt", r.Certificate!.Issuer));
            monitor.Observe([Tls(3)]);
        }
        Assert.Equal(1, _probe.Calls);

        // Результат переживает перезапуск.
        await using var next = Create(active: true);
        await next.LoadAsync();
        Assert.NotNull(next.Enrich(Tls(4)).Certificate);
    }

    [Fact]
    public async Task Nothing_is_probed_while_paused_or_for_unsuitable_connections()
    {
        _probe.Gate.SetResult();
        await using (var paused = Create(active: false))
        {
            paused.Observe([Tls(1)]);
            await Task.Delay(200);
        }
        await using (var active = Create(active: true))
        {
            active.Observe([Tls(1) with { RemoteAddress = "192.168.1.1" }, Tls(2) with { Domain = null },
                Tls(3) with { Security = null }, Tls(4) with { Direction = ConnectionDirection.Inbound }]);
            await Task.Delay(200);
        }
        Assert.Equal(0, _probe.Calls);
    }

    private static ConnectionRecord Tls(long seq) => Record(1, seq, r => r with { Domain = "a.example", Security = "TLS 1.3" });

    private CertificateMonitor Create(bool active)
    {
        var monitor = new CertificateMonitor(_store, _probe, () => active);
        monitor.Checked += (_, records) => _checked.TrySetResult(records);
        return monitor;
    }

    private sealed class FakeProbe : ICertificateProbe
    {
        private int _calls;
        public int Calls => _calls;
        public TaskCompletionSource Gate { get; } = new();

        public async Task<CertificateInfo> CheckAsync(string host, string address, int port, CancellationToken ct)
        {
            Interlocked.Increment(ref _calls);
            await Gate.Task.WaitAsync(ct);
            var now = DateTimeOffset.Now;
            return CertificateInfo.Received(host, port, now, "Let's Encrypt", now.AddDays(-30), now.AddDays(60), null);
        }
    }
}
