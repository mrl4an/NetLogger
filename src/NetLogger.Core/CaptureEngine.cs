namespace NetLogger.Core;

/// <summary>Управляет записью: источники → трекер → хранилище. Каждый запуск создаёт отдельный период.</summary>
public sealed class CaptureEngine(
    Func<IReadOnlyList<ICaptureSource>> sourceFactory,
    IConnectionStore store,
    IProcessResolver processes,
    RiskAssessor risk,
    TimeSpan? flushInterval = null) : IAsyncDisposable
{
    private const int MaxPending = 200_000;
    private readonly TimeSpan _flushInterval = flushInterval ?? TimeSpan.FromSeconds(1);
    private readonly SemaphoreSlim _transition = new(1, 1);
    // Последние несохранённые версии записей; остаются здесь, пока база недоступна.
    private readonly Dictionary<(long, long), ConnectionRecord> _pending = [];
    private Run? _run;

    public bool IsRecording => _run is not null;
    public CaptureSession? CurrentSession => _run?.Session;
    public long LostEvents => _run?.Sources.Sum(s => s.LostEvents) ?? 0;

    /// <summary>Записи, вытесненные из памяти за время недоступности базы.</summary>
    public long DroppedRecords { get; private set; }

    /// <summary>Вызывается из фонового потока после успешного сохранения.</summary>
    public event Action<IReadOnlyList<ConnectionRecord>>? RecordsSaved;

    /// <summary>Ошибка сохранения; null означает, что запись в базу восстановилась.</summary>
    public event Action<Exception?>? StoreStatusChanged;

    /// <summary>Начинает новый период. Возвращает предупреждения необязательных источников.</summary>
    public async Task<IReadOnlyList<string>> StartAsync()
    {
        await _transition.WaitAsync();
        try
        {
            if (_run is not null) return [];
            await FlushAsync([]);

            var session = await store.BeginSessionAsync(DateTimeOffset.Now);
            var tracker = new FlowTracker(session.Id, processes);
            var started = new List<ICaptureSource>();
            var warnings = new List<string>();
            var sources = sourceFactory();
            try
            {
                foreach (var source in sources)
                {
                    try
                    {
                        await Task.Run(() => source.Start(tracker));
                        started.Add(source);
                    }
                    catch (Exception ex) when (!source.IsRequired)
                    {
                        warnings.Add($"{source.Name}: {ex.Message}");
                        source.Dispose();
                    }
                }
            }
            catch
            {
                foreach (var source in sources) source.Dispose();
                await store.DeleteSessionAsync(session.Id);
                throw;
            }

            var stop = new CancellationTokenSource();
            _run = new Run(session, tracker, started, stop, Task.Run(() => FlushLoopAsync(tracker, stop.Token)));
            return warnings;
        }
        finally { _transition.Release(); }
    }

    /// <summary>Останавливает захват и сохраняет период целиком.</summary>
    /// <exception cref="Exception">База недоступна; данные остаются в памяти до следующей попытки.</exception>
    public async Task PauseAsync()
    {
        await _transition.WaitAsync();
        try
        {
            if (_run is not { } run) return;
            await Task.Run(() => { foreach (var source in run.Sources) source.Dispose(); });
            await run.Stop.CancelAsync();
            await run.Loop;
            run.Stop.Dispose();
            _run = null;
            await FlushAsync(run.Tracker.CloseAll());
            await store.EndSessionAsync(run.Session.Id, DateTimeOffset.Now);
        }
        finally { _transition.Release(); }
    }

    public async ValueTask DisposeAsync() => await PauseAsync();

    private async Task FlushLoopAsync(FlowTracker tracker, CancellationToken ct)
    {
        var failing = false;
        while (true)
        {
            try { await Task.Delay(_flushInterval, ct); }
            catch (OperationCanceledException) { return; }

            try
            {
                await FlushAsync(tracker.CollectChanges(DateTimeOffset.Now));
                if (failing) StoreStatusChanged?.Invoke(null);
                failing = false;
            }
            catch (Exception ex)
            {
                if (!failing) StoreStatusChanged?.Invoke(ex);
                failing = true;
            }
        }
    }

    private async Task FlushAsync(IReadOnlyList<ConnectionRecord> changes)
    {
        foreach (var r in changes) _pending[(r.SessionId, r.Sequence)] = risk.Assess(r);
        if (_pending.Count == 0) return;
        if (_pending.Count > MaxPending)
        {
            var excess = _pending.Keys.Order().Take(_pending.Count - MaxPending).ToList();
            foreach (var key in excess) _pending.Remove(key);
            DroppedRecords += excess.Count;
        }

        var batch = _pending.Values.ToList();
        await store.UpsertAsync(batch);
        _pending.Clear();
        RecordsSaved?.Invoke(batch);
    }

    private sealed record Run(
        CaptureSession Session, FlowTracker Tracker, IReadOnlyList<ICaptureSource> Sources,
        CancellationTokenSource Stop, Task Loop);
}
