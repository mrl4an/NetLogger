using System.Data.Common;
using System.Text;
using NetLogger.Core;

namespace NetLogger.Storage;

/// <summary>Общая реализация; наследники задают подключение, схему и размер базы.</summary>
public abstract class SqlConnectionStore : IConnectionStore
{
    private const string Columns =
        "session_id, seq, started_at, last_seen_at, is_closed, pid, process_name, process_path, protocol, direction, " +
        "local_address, local_port, remote_address, remote_port, domain, domain_source, security, bytes_sent, bytes_received, risk_flags, risk_score";

    private const string CertificateColumns = "host, port, checked_at, issuer, not_before, not_after, error, risk_flags, risk_score";

    private static readonly string SelectSql =
        $"SELECT {Prefixed("c", Columns)}, {Prefixed("k", CertificateColumns)} FROM connections c " +
        "LEFT JOIN certificates k ON k.host = c.domain AND k.port = c.remote_port";

    private const string UpsertSql =
        $"""
         INSERT INTO connections ({Columns}) VALUES
         (@session_id, @seq, @started_at, @last_seen_at, @is_closed, @pid, @process_name, @process_path, @protocol, @direction,
          @local_address, @local_port, @remote_address, @remote_port, @domain, @domain_source, @security, @bytes_sent, @bytes_received, @risk_flags, @risk_score)
         ON CONFLICT (session_id, seq) DO UPDATE SET
           last_seen_at = excluded.last_seen_at, is_closed = excluded.is_closed, domain = excluded.domain,
           domain_source = excluded.domain_source, security = excluded.security,
           bytes_sent = excluded.bytes_sent, bytes_received = excluded.bytes_received,
           risk_flags = excluded.risk_flags, risk_score = excluded.risk_score
         """;

    protected abstract string SchemaSql { get; }

    protected abstract string ClearSql { get; }

    /// <summary>Выражение для приведения столбца к нижнему регистру с поддержкой кириллицы.</summary>
    protected abstract string LowerSql(string column);

    protected abstract Task<DbConnection> OpenAsync(CancellationToken ct);

    public abstract Task<long> GetSizeInBytesAsync(CancellationToken ct = default);

    public virtual async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await ExecuteAsync(connection, SchemaSql, [], ct);
        // Базы первой версии не содержали оценки риска.
        await AddMissingColumnAsync(connection, "connections", "risk_flags", ct);
        await AddMissingColumnAsync(connection, "connections", "risk_score", ct);
    }

    public async Task<CaptureSession> BeginSessionAsync(DateTimeOffset startedAt, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = Command(connection,
            "INSERT INTO sessions (started_at) VALUES (@t) RETURNING id", [("@t", Ms(startedAt))]);
        var id = Convert.ToInt64(await command.ExecuteScalarAsync(ct));
        return new CaptureSession(id, startedAt, null, 0);
    }

    public async Task EndSessionAsync(long sessionId, DateTimeOffset endedAt, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await ExecuteAsync(connection, "UPDATE sessions SET ended_at = @t WHERE id = @id",
            [("@t", Ms(endedAt)), ("@id", sessionId)], ct);
    }

    public async Task RecoverOpenSessionsAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await ExecuteAsync(connection,
            """
            UPDATE sessions SET ended_at = COALESCE(
                (SELECT MAX(last_seen_at) FROM connections c WHERE c.session_id = sessions.id), started_at)
            WHERE ended_at IS NULL
            """, [], ct);
    }

    public async Task<IReadOnlyList<CaptureSession>> GetSessionsAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = Command(connection,
            """
            SELECT id, started_at, ended_at, (SELECT COUNT(*) FROM connections c WHERE c.session_id = s.id)
            FROM sessions s ORDER BY started_at DESC, id DESC
            """, []);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new List<CaptureSession>();
        while (await reader.ReadAsync(ct))
            result.Add(new CaptureSession(reader.GetInt64(0), Time(reader.GetInt64(1)),
                reader.IsDBNull(2) ? null : Time(reader.GetInt64(2)), reader.GetInt64(3)));
        return result;
    }

    public async Task DeleteSessionAsync(long sessionId, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using (var transaction = await connection.BeginTransactionAsync(ct))
        {
            await ExecuteAsync(connection, "DELETE FROM connections WHERE session_id = @id", [("@id", sessionId)], ct, transaction);
            await ExecuteAsync(connection, "DELETE FROM sessions WHERE id = @id", [("@id", sessionId)], ct, transaction);
            await transaction.CommitAsync(ct);
        }
        await ReclaimSpaceAsync(connection, ct);
    }

    public async Task ClearAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using (var transaction = await connection.BeginTransactionAsync(ct))
        {
            await ExecuteAsync(connection, ClearSql, [], ct, transaction);
            await transaction.CommitAsync(ct);
        }
        await ReclaimSpaceAsync(connection, ct);
    }

    public async Task<int> DeleteOlderThanAsync(DateTimeOffset threshold, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        int deleted;
        await using (var transaction = await connection.BeginTransactionAsync(ct))
        {
            deleted = await ExecuteAsync(connection, "DELETE FROM connections WHERE started_at < @t AND is_closed = 1",
                [("@t", Ms(threshold))], ct, transaction);
            await ExecuteAsync(connection,
                """
                DELETE FROM sessions WHERE ended_at < @t
                AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.session_id = sessions.id)
                """, [("@t", Ms(threshold))], ct, transaction);
            await transaction.CommitAsync(ct);
        }
        if (deleted > 0) await ReclaimSpaceAsync(connection, ct);
        return deleted;
    }

    public async Task UpsertAsync(IReadOnlyCollection<ConnectionRecord> records, CancellationToken ct = default)
    {
        if (records.Count == 0) return;
        await using var connection = await OpenAsync(ct);
        await using var transaction = await connection.BeginTransactionAsync(ct);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = UpsertSql;
        foreach (var record in records)
        {
            var values = Values(record);
            for (var i = 0; i < values.Length; i++)
            {
                if (command.Parameters.Count <= i) AddParameter(command, values[i].Name, values[i].Value);
                else command.Parameters[i].Value = values[i].Value ?? DBNull.Value;
            }
            await command.ExecuteNonQueryAsync(ct);
        }
        await transaction.CommitAsync(ct);
    }

    public async Task<IReadOnlyList<ConnectionRecord>> QueryAsync(
        ConnectionFilter filter, int limit, PageCursor? after = null, CancellationToken ct = default)
    {
        var (where, parameters) = BuildWhere(filter, after);
        parameters.Add(("@limit", (long)limit));
        await using var connection = await OpenAsync(ct);
        await using var command = Command(connection,
            $"{SelectSql}{where} ORDER BY c.started_at DESC, c.session_id DESC, c.seq DESC LIMIT @limit",
            parameters);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new List<ConnectionRecord>();
        while (await reader.ReadAsync(ct)) result.Add(Read(reader));
        return result;
    }

    public async Task SaveCertificateAsync(CertificateInfo c, CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await ExecuteAsync(connection,
            $"""
             INSERT INTO certificates ({CertificateColumns})
             VALUES (@host, @port, @checked_at, @issuer, @not_before, @not_after, @error, @risk_flags, @risk_score)
             ON CONFLICT (host, port) DO UPDATE SET
               checked_at = excluded.checked_at, issuer = excluded.issuer, not_before = excluded.not_before,
               not_after = excluded.not_after, error = excluded.error,
               risk_flags = excluded.risk_flags, risk_score = excluded.risk_score
             """,
            [
                ("@host", c.Host), ("@port", c.Port), ("@checked_at", Ms(c.CheckedAt)), ("@issuer", c.Issuer),
                ("@not_before", c.NotBefore is { } from ? Ms(from) : null), ("@not_after", c.NotAfter is { } to ? Ms(to) : null),
                ("@error", c.Error), ("@risk_flags", (int)c.RiskFlags), ("@risk_score", Risk.Score(c.RiskFlags))
            ], ct);
    }

    public async Task<IReadOnlyList<CertificateInfo>> GetCertificatesAsync(CancellationToken ct = default)
    {
        await using var connection = await OpenAsync(ct);
        await using var command = Command(connection, $"SELECT {CertificateColumns} FROM certificates", []);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var result = new List<CertificateInfo>();
        while (await reader.ReadAsync(ct)) result.Add(ReadCertificate(reader, 0));
        return result;
    }

    public virtual ValueTask DisposeAsync() => ValueTask.CompletedTask;

    protected virtual Task ReclaimSpaceAsync(DbConnection connection, CancellationToken ct) => Task.CompletedTask;

    protected static async Task<int> ExecuteAsync(DbConnection connection, string sql,
        IEnumerable<(string, object?)> parameters, CancellationToken ct, DbTransaction? transaction = null)
    {
        await using var command = Command(connection, sql, parameters);
        command.Transaction = transaction;
        return await command.ExecuteNonQueryAsync(ct);
    }

    protected static DbCommand Command(DbConnection connection, string sql, IEnumerable<(string, object?)> parameters)
    {
        var command = connection.CreateCommand();
        command.CommandText = sql;
        foreach (var (name, value) in parameters) AddParameter(command, name, value);
        return command;
    }

    private static async Task AddMissingColumnAsync(DbConnection connection, string table, string column, CancellationToken ct)
    {
        await using (var command = Command(connection, $"SELECT * FROM {table} WHERE 1 = 0", []))
        await using (var reader = await command.ExecuteReaderAsync(ct))
            if (Enumerable.Range(0, reader.FieldCount).Any(i => reader.GetName(i) == column)) return;
        await ExecuteAsync(connection, $"ALTER TABLE {table} ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0", [], ct);
    }

    private static string Prefixed(string alias, string columns) =>
        string.Join(", ", columns.Split(", ").Select(c => $"{alias}.{c}"));

    private static void AddParameter(DbCommand command, string name, object? value)
    {
        var parameter = command.CreateParameter();
        parameter.ParameterName = name;
        parameter.Value = value ?? DBNull.Value;
        command.Parameters.Add(parameter);
    }

    private (string Where, List<(string, object?)> Parameters) BuildWhere(ConnectionFilter f, PageCursor? after)
    {
        var conditions = new List<string>();
        var parameters = new List<(string, object?)>();
        if (f.SessionId is { } session) Add("c.session_id = @session", ("@session", session));
        // Дробная часть миллисекунды в базе отброшена, границы фильтра задаются целыми секундами.
        if (f.From is { } from) Add("c.started_at >= @from", ("@from", Ms(from)));
        if (f.To is { } to) Add("c.started_at < @to", ("@to", Ms(to)));
        if (f.Protocol is { } protocol) Add("c.protocol = @protocol", ("@protocol", (int)protocol));
        if (f.Security == SecurityFilter.Encrypted) Add("c.security IS NOT NULL");
        if (f.Security == SecurityFilter.NotEncrypted) Add("c.security IS NULL");
        if (f.OnlyWithoutDomain) Add("c.domain IS NULL");
        if (CertificateCondition(f.Certificate) is { } certificate) Add(certificate);
        if (f.MinRisk > 0) Add("c.risk_score + COALESCE(k.risk_score, 0) >= @risk", ("@risk", f.MinRisk));
        for (var i = 0; i < f.Exclude.Count; i++) AddExclusion(f.Exclude[i], $"@w{i}");
        if (f.Ports.Count > 0)
        {
            var ranges = new StringBuilder();
            for (var i = 0; i < f.Ports.Count; i++)
            {
                if (i > 0) ranges.Append(" OR ");
                ranges.Append($"c.remote_port BETWEEN @p{i}a AND @p{i}b OR c.local_port BETWEEN @p{i}a AND @p{i}b");
                parameters.Add(($"@p{i}a", f.Ports[i].From));
                parameters.Add(($"@p{i}b", f.Ports[i].To));
            }
            Add($"({ranges})");
        }
        if (!string.IsNullOrWhiteSpace(f.Text))
        {
            var text = EscapeLike(f.Text.Trim().ToLowerInvariant());
            string[] columns = ["c.domain", "c.process_name", "c.process_path", "c.remote_address", "k.issuer"];
            Add("(" + string.Join(" OR ", columns.Select(c => $@"{LowerSql(c)} LIKE @text ESCAPE '\'")) + ")", ("@text", $"%{text}%"));
        }
        if (after is not null)
            Add("(c.started_at, c.session_id, c.seq) < (@c1, @c2, @c3)",
                ("@c1", Ms(after.StartedAt)), ("@c2", after.SessionId), ("@c3", after.Sequence));

        return (conditions.Count == 0 ? "" : " WHERE " + string.Join(" AND ", conditions), parameters);

        void AddExclusion(WhitelistRule rule, string name)
        {
            var pattern = (name, (object?)rule.Pattern);
            switch (rule.Kind)
            {
                case WhitelistKind.Domain:
                    Add($@"NOT (COALESCE(c.domain, '') = {name} OR COALESCE(c.domain, '') LIKE {name}s ESCAPE '\')",
                        pattern, (name + "s", "%." + EscapeLike(rule.Pattern)));
                    break;
                case WhitelistKind.Program:
                    Add($"COALESCE({LowerSql(rule.IsPath ? "c.process_path" : "c.process_name")}, '') <> {name}", pattern);
                    break;
                default:
                    Add($"NOT (COALESCE({LowerSql("k.issuer")}, '') = {name} AND (COALESCE(k.risk_flags, 0) & {(int)RiskFlags.InvalidCertificate}) = 0)", pattern);
                    break;
            }
        }

        void Add(string condition, params (string, object?)[] values)
        {
            conditions.Add(condition);
            parameters.AddRange(values);
        }
    }

    private static string? CertificateCondition(CertificateFilter filter) => filter switch
    {
        CertificateFilter.LetsEncrypt => $"(k.risk_flags & {(int)RiskFlags.LetsEncrypt}) <> 0",
        CertificateFilter.NotLetsEncrypt => $"k.issuer IS NOT NULL AND (k.risk_flags & {(int)RiskFlags.LetsEncrypt}) = 0",
        CertificateFilter.Invalid => $"(k.risk_flags & {(int)RiskFlags.InvalidCertificate}) <> 0",
        CertificateFilter.Unknown => "k.issuer IS NULL",
        _ => null
    };

    private static string EscapeLike(string text) => text.Replace(@"\", @"\\").Replace("%", @"\%").Replace("_", @"\_");

    private static (string Name, object? Value)[] Values(ConnectionRecord r) =>
    [
        ("@session_id", r.SessionId), ("@seq", r.Sequence), ("@started_at", Ms(r.StartedAt)),
        ("@last_seen_at", Ms(r.LastSeenAt)), ("@is_closed", r.IsClosed ? 1 : 0), ("@pid", r.ProcessId),
        ("@process_name", r.ProcessName), ("@process_path", r.ProcessPath), ("@protocol", (int)r.Protocol),
        ("@direction", (int)r.Direction), ("@local_address", r.LocalAddress), ("@local_port", r.LocalPort),
        ("@remote_address", r.RemoteAddress), ("@remote_port", r.RemotePort), ("@domain", r.Domain),
        ("@domain_source", (int)r.DomainSource), ("@security", r.Security),
        ("@bytes_sent", r.BytesSent), ("@bytes_received", r.BytesReceived),
        ("@risk_flags", (int)r.RiskFlags), ("@risk_score", Risk.Score(r.RiskFlags))
    ];

    private static ConnectionRecord Read(DbDataReader r) => new()
    {
        SessionId = r.GetInt64(0), Sequence = r.GetInt64(1), StartedAt = Time(r.GetInt64(2)), LastSeenAt = Time(r.GetInt64(3)),
        IsClosed = r.GetInt32(4) != 0, ProcessId = r.GetInt32(5), ProcessName = r.GetString(6),
        ProcessPath = r.IsDBNull(7) ? null : r.GetString(7), Protocol = (TransportProtocol)r.GetInt32(8),
        Direction = (ConnectionDirection)r.GetInt32(9), LocalAddress = r.GetString(10), LocalPort = r.GetInt32(11),
        RemoteAddress = r.GetString(12), RemotePort = r.GetInt32(13), Domain = r.IsDBNull(14) ? null : r.GetString(14),
        DomainSource = (DomainSource)r.GetInt32(15), Security = r.IsDBNull(16) ? null : r.GetString(16),
        BytesSent = r.GetInt64(17), BytesReceived = r.GetInt64(18),
        RiskFlags = (RiskFlags)r.GetInt32(19), Certificate = r.IsDBNull(21) ? null : ReadCertificate(r, 21)
    };

    private static CertificateInfo ReadCertificate(DbDataReader r, int i) => new()
    {
        Host = r.GetString(i), Port = r.GetInt32(i + 1), CheckedAt = Time(r.GetInt64(i + 2)),
        Issuer = r.IsDBNull(i + 3) ? null : r.GetString(i + 3),
        NotBefore = r.IsDBNull(i + 4) ? null : Time(r.GetInt64(i + 4)),
        NotAfter = r.IsDBNull(i + 5) ? null : Time(r.GetInt64(i + 5)),
        Error = r.IsDBNull(i + 6) ? null : r.GetString(i + 6), RiskFlags = (RiskFlags)r.GetInt32(i + 7)
    };

    private static long Ms(DateTimeOffset time) => time.ToUnixTimeMilliseconds();
    private static DateTimeOffset Time(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms).ToLocalTime();
}
