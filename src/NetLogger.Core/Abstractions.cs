namespace NetLogger.Core;

public interface INetworkEventSink
{
    void Publish(NetworkEvent networkEvent);
}

/// <summary>Источник событий. Экземпляр одноразовый: Start один раз, затем Dispose.</summary>
public interface ICaptureSource : IDisposable
{
    string Name { get; }

    /// <summary>Без обязательного источника запись не начинается; сбой остальных даёт предупреждение.</summary>
    bool IsRequired { get; }

    /// <summary>Число событий, потерянных источником с момента старта.</summary>
    long LostEvents { get; }

    void Start(INetworkEventSink sink);
}

public sealed record ProcessDetails(string Name, string? Path);

public interface IProcessResolver
{
    ProcessDetails Resolve(int processId);
}

/// <summary>Позиция последней загруженной записи для постраничного чтения.</summary>
public sealed record PageCursor(DateTimeOffset StartedAt, long SessionId, long Sequence)
{
    public static PageCursor After(ConnectionRecord r) => new(r.StartedAt, r.SessionId, r.Sequence);
}

public interface IConnectionStore : IAsyncDisposable
{
    Task InitializeAsync(CancellationToken ct = default);
    Task<CaptureSession> BeginSessionAsync(DateTimeOffset startedAt, CancellationToken ct = default);
    Task EndSessionAsync(long sessionId, DateTimeOffset endedAt, CancellationToken ct = default);

    /// <summary>Закрывает периоды, оставшиеся открытыми после аварийного завершения.</summary>
    Task RecoverOpenSessionsAsync(CancellationToken ct = default);
    Task<IReadOnlyList<CaptureSession>> GetSessionsAsync(CancellationToken ct = default);
    Task DeleteSessionAsync(long sessionId, CancellationToken ct = default);

    /// <summary>Удаляет все периоды, соединения и сведения о сертификатах.</summary>
    Task ClearAsync(CancellationToken ct = default);
    Task<int> DeleteOlderThanAsync(DateTimeOffset threshold, CancellationToken ct = default);
    Task UpsertAsync(IReadOnlyCollection<ConnectionRecord> records, CancellationToken ct = default);

    /// <summary>Возвращает записи от новых к старым.</summary>
    Task<IReadOnlyList<ConnectionRecord>> QueryAsync(
        ConnectionFilter filter, int limit, PageCursor? after = null, CancellationToken ct = default);
    Task SaveCertificateAsync(CertificateInfo certificate, CancellationToken ct = default);
    Task<IReadOnlyList<CertificateInfo>> GetCertificatesAsync(CancellationToken ct = default);
    Task<long> GetSizeInBytesAsync(CancellationToken ct = default);
}
