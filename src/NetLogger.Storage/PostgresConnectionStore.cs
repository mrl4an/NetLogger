using System.Data.Common;
using Npgsql;

namespace NetLogger.Storage;

public sealed record PostgresOptions(string Host, int Port, string Database, string User, string Password)
{
    internal string ConnectionString(string? database = null) => new NpgsqlConnectionStringBuilder
    {
        Host = Host, Port = Port, Database = database ?? Database, Username = User, Password = Password,
        Timeout = 5, ApplicationName = "NetLogger"
    }.ToString();
}

public sealed class PostgresConnectionStore(PostgresOptions options) : SqlConnectionStore
{
    private readonly NpgsqlDataSource _source = NpgsqlDataSource.Create(options.ConnectionString());

    protected override string SchemaSql =>
        """
        CREATE TABLE IF NOT EXISTS sessions (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            started_at BIGINT NOT NULL,
            ended_at BIGINT
        );
        CREATE TABLE IF NOT EXISTS connections (
            session_id BIGINT NOT NULL, seq BIGINT NOT NULL,
            started_at BIGINT NOT NULL, last_seen_at BIGINT NOT NULL, is_closed INTEGER NOT NULL,
            pid INTEGER NOT NULL, process_name TEXT NOT NULL, process_path TEXT,
            protocol INTEGER NOT NULL, direction INTEGER NOT NULL,
            local_address TEXT NOT NULL, local_port INTEGER NOT NULL,
            remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL,
            domain TEXT, domain_source INTEGER NOT NULL, security TEXT,
            bytes_sent BIGINT NOT NULL, bytes_received BIGINT NOT NULL,
            risk_flags INTEGER NOT NULL DEFAULT 0, risk_score INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (session_id, seq)
        );
        CREATE TABLE IF NOT EXISTS certificates (
            host TEXT NOT NULL, port INTEGER NOT NULL, checked_at BIGINT NOT NULL,
            issuer TEXT, not_before BIGINT, not_after BIGINT, error TEXT,
            risk_flags INTEGER NOT NULL, risk_score INTEGER NOT NULL,
            PRIMARY KEY (host, port)
        );
        CREATE INDEX IF NOT EXISTS ix_connections_started ON connections (started_at, session_id, seq);
        """;

    // В отличие от DELETE сразу возвращает место на диске.
    protected override string ClearSql => "TRUNCATE connections, sessions, certificates";

    /// <summary>Создаёт базу, если её ещё нет, и готовит схему.</summary>
    public override async Task InitializeAsync(CancellationToken ct = default)
    {
        try
        {
            await base.InitializeAsync(ct);
        }
        catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.InvalidCatalogName)
        {
            await using (var admin = new NpgsqlConnection(options.ConnectionString("postgres")))
            {
                await admin.OpenAsync(ct);
                await ExecuteAsync(admin, $"CREATE DATABASE \"{options.Database.Replace("\"", "\"\"")}\" ENCODING 'UTF8' TEMPLATE template0", [], ct);
            }
            await base.InitializeAsync(ct);
        }
    }

    public override async Task<long> GetSizeInBytesAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = Command(connection, "SELECT pg_database_size(current_database())", []);
        return Convert.ToInt64(await command.ExecuteScalarAsync(ct));
    }

    // Локаль базы может быть "C", где lower() обрабатывает только ASCII, поэтому правила ICU указаны явно.
    protected override string LowerSql(string column) => $"lower({column} COLLATE \"und-x-icu\")";

    protected override async Task<DbConnection> OpenAsync(CancellationToken ct) => await _source.OpenConnectionAsync(ct);

    public override ValueTask DisposeAsync() => _source.DisposeAsync();
}
