using System.Data.Common;
using Microsoft.Data.Sqlite;

namespace NetLogger.Storage;

public sealed class SqliteConnectionStore(string path) : SqlConnectionStore
{
    private readonly string _connectionString =
        new SqliteConnectionStringBuilder { DataSource = path, DefaultTimeout = 30 }.ToString();

    protected override string SchemaSql =>
        """
        CREATE TABLE IF NOT EXISTS sessions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            started_at INTEGER NOT NULL,
            ended_at INTEGER
        );
        CREATE TABLE IF NOT EXISTS connections (
            session_id INTEGER NOT NULL, seq INTEGER NOT NULL,
            started_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL, is_closed INTEGER NOT NULL,
            pid INTEGER NOT NULL, process_name TEXT NOT NULL, process_path TEXT,
            protocol INTEGER NOT NULL, direction INTEGER NOT NULL,
            local_address TEXT NOT NULL, local_port INTEGER NOT NULL,
            remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL,
            domain TEXT, domain_source INTEGER NOT NULL, security TEXT,
            bytes_sent INTEGER NOT NULL, bytes_received INTEGER NOT NULL,
            risk_flags INTEGER NOT NULL DEFAULT 0, risk_score INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (session_id, seq)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS certificates (
            host TEXT NOT NULL, port INTEGER NOT NULL, checked_at INTEGER NOT NULL,
            issuer TEXT, not_before INTEGER, not_after INTEGER, error TEXT,
            risk_flags INTEGER NOT NULL, risk_score INTEGER NOT NULL,
            PRIMARY KEY (host, port)
        );
        CREATE INDEX IF NOT EXISTS ix_connections_started ON connections (started_at, session_id, seq);
        """;

    protected override string ClearSql => "DELETE FROM connections; DELETE FROM sessions; DELETE FROM certificates;";

    public override async Task InitializeAsync(CancellationToken ct = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(path))!);
        await using (var connection = await OpenAsync(ct))
            // auto_vacuum действует, только если задан до создания таблиц.
            await ExecuteAsync(connection, "PRAGMA auto_vacuum = INCREMENTAL; PRAGMA journal_mode = WAL;", [], ct);
        await base.InitializeAsync(ct);
    }

    public override Task<long> GetSizeInBytesAsync(CancellationToken ct = default) =>
        Task.FromResult(new[] { path, path + "-wal" }.Select(p => new FileInfo(p)).Where(f => f.Exists).Sum(f => f.Length));

    protected override string LowerSql(string column) => $"lower({column})";

    protected override async Task<DbConnection> OpenAsync(CancellationToken ct)
    {
        var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(ct);
        // Встроенная lower() понимает только ASCII, а имена программ бывают на кириллице.
        connection.CreateFunction("lower", (string? s) => s?.ToLowerInvariant(), isDeterministic: true);
        await ExecuteAsync(connection, "PRAGMA synchronous = NORMAL", [], ct);
        return connection;
    }

    protected override async Task ReclaimSpaceAsync(DbConnection connection, CancellationToken ct)
    {
        // Прагма освобождает по странице на шаг, поэтому результат нужно дочитать до конца.
        await using (var command = Command(connection, "PRAGMA incremental_vacuum", []))
        await using (var reader = await command.ExecuteReaderAsync(ct))
            while (await reader.ReadAsync(ct)) { }
        // Без этого удалённые данные оставались бы на диске в журнале WAL.
        await ExecuteAsync(connection, "PRAGMA wal_checkpoint(TRUNCATE)", [], ct);
    }

    public override ValueTask DisposeAsync()
    {
        using var connection = new SqliteConnection(_connectionString);
        SqliteConnection.ClearPool(connection);
        return ValueTask.CompletedTask;
    }
}
