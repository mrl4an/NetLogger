using NetLogger.Core;
using NetLogger.Storage;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public sealed class CaptureEngineTests : IAsyncLifetime
{
    private readonly string _directory = Directory.CreateTempSubdirectory("netlogger-test").FullName;
    private readonly List<FakeSource> _sources = [];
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
    public async Task Each_recording_is_a_saved_period_and_pause_stops_capture()
    {
        await using var engine = Engine(() => [new FakeSource()]);
        await engine.StartAsync();
        _sources[0].Emit(50001);
        await engine.PauseAsync(); // раньше первого планового сохранения
        _sources[0].Emit(50002);
        await engine.StartAsync();
        _sources[1].Emit(50003);
        await engine.PauseAsync();

        Assert.All(_sources, s => Assert.True(s.Disposed));
        var sessions = await _store.GetSessionsAsync();
        Assert.Equal([1L, 1L], sessions.Select(s => s.ConnectionCount));
        Assert.All(sessions, s => Assert.NotNull(s.EndedAt));
        var records = await _store.QueryAsync(ConnectionFilter.Empty, 10);
        Assert.Equal([50001, 50003], records.Select(r => r.LocalPort).Order());
        Assert.All(records, r => Assert.True(r.IsClosed));
    }

    [Fact]
    public async Task Optional_source_failure_is_a_warning()
    {
        await using var engine = Engine(() => [new FakeSource(), new FakeSource(required: false, fail: true)]);
        Assert.Single(await engine.StartAsync());
        Assert.True(engine.IsRecording);
    }

    [Fact]
    public async Task Required_source_failure_leaves_no_empty_period()
    {
        await using var engine = Engine(() => [new FakeSource(fail: true)]);
        await Assert.ThrowsAsync<InvalidOperationException>(engine.StartAsync);
        Assert.False(engine.IsRecording);
        Assert.Empty(await _store.GetSessionsAsync());
    }

    private CaptureEngine Engine(Func<IReadOnlyList<FakeSource>> create) => new(() =>
    {
        var sources = create();
        _sources.AddRange(sources);
        return sources;
    }, _store, new FakeProcesses(), new RiskAssessor(new FakeSignatures()), TimeSpan.FromMinutes(1));

    private sealed class FakeSource(bool required = true, bool fail = false) : ICaptureSource
    {
        private INetworkEventSink? _sink;
        public string Name => "fake";
        public bool IsRequired => required;
        public long LostEvents => 0;
        public bool Disposed { get; private set; }

        public void Start(INetworkEventSink sink)
        {
            if (fail) throw new InvalidOperationException("сбой");
            _sink = sink;
        }

        public void Emit(int port)
        {
            if (!Disposed) _sink!.Publish(new FlowEvent(DateTimeOffset.Now, FlowEventKind.Connect, Key(port), 1));
        }

        public void Dispose() => Disposed = true;
    }
}
