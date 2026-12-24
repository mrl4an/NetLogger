using NetLogger.Core;
using NetLogger.Storage;
using static NetLogger.Tests.TestData;

namespace NetLogger.Tests;

public abstract class StoreTests : IAsyncLifetime
{
    protected IConnectionStore Store = null!;

    protected abstract IConnectionStore Create();

    public async Task InitializeAsync()
    {
        Store = Create();
        await Store.InitializeAsync();
        await Store.InitializeAsync(); // повторный запуск не должен ломать базу
    }

    public virtual async Task DisposeAsync() => await Store.DisposeAsync();

    [Fact]
    public async Task Upsert_updates_existing_record()
    {
        var s = await Store.BeginSessionAsync(T0);
        await Store.UpsertAsync([Record(s.Id, 1)]);
        var updated = Record(s.Id, 1, r => r with
            { Domain = "a.example", DomainSource = DomainSource.Sni, Security = "TLS 1.3", BytesSent = 5_000_000_000, IsClosed = true, RiskFlags = RiskFlags.NoDomain });
        await Store.UpsertAsync([updated]);
        Assert.Equal(updated, Assert.Single(await Store.QueryAsync(ConnectionFilter.Empty, 10)));
        Assert.True(await Store.GetSizeInBytesAsync() > 0);
    }

    [Fact]
    public async Task Sql_filter_agrees_with_in_memory_filter()
    {
        var s1 = await Store.BeginSessionAsync(T0);
        var s2 = await Store.BeginSessionAsync(T0);
        ConnectionRecord[] all =
        [
            Record(s1.Id, 1, r => r with { Domain = "Mail.example", Security = "TLS 1.2" }),
            Record(s1.Id, 2, r => r with { ProcessName = "Браузер.exe", RemotePort = 80 }),
            Record(s1.Id, 3, r => r with { Protocol = TransportProtocol.Udp, RemotePort = 53, ProcessPath = @"C:\my_apps\x.exe" }),
            Record(s2.Id, 1, r => r with { LocalPort = 8080, RemotePort = 60000, RemoteAddress = "2606:4700::1", Domain = "100%.example" }),
            Record(s2.Id, 2, r => r with { ProcessPath = @"C:\myXapps\x.exe", Security = "QUIC" }),
            Record(s2.Id, 3, r => r with { Domain = "a.shop.example", RiskFlags = RiskFlags.UnusualPort }),
            Record(s2.Id, 4, r => r with { Domain = "shop.example", RiskFlags = RiskFlags.NoDomain | RiskFlags.UnusualPort }),
            Record(s2.Id, 5, r => r with { Domain = "myshop.example" }),
            Record(s2.Id, 6, r => r with { Domain = "down.example" })
        ];
        await Store.UpsertAsync(all);
        CertificateInfo[] certificates =
        [
            CertificateInfo.Received("Mail.example", 443, T0, "Let's Encrypt", T0.AddDays(-1), T0.AddDays(80), null),
            CertificateInfo.Received("a.shop.example", 443, T0, "Bad CA", T0.AddDays(-60), T0.AddDays(80), "издатель не является доверенным"),
            CertificateInfo.Received("shop.example", 443, T0, "Good CA", T0.AddDays(-60), T0.AddDays(80), null),
            CertificateInfo.Failed("down.example", 443, T0, "нет ответа")
        ];
        foreach (var c in certificates)
        {
            await Store.SaveCertificateAsync(CertificateInfo.Failed(c.Host, c.Port, T0.AddDays(-2), "старое"));
            await Store.SaveCertificateAsync(c);
        }
        Assert.Equal(certificates.OrderBy(c => c.Host), (await Store.GetCertificatesAsync()).OrderBy(c => c.Host));
        all = [.. all.Select(r => r with { Certificate = certificates.FirstOrDefault(c => c.Host == r.Domain && c.Port == r.RemotePort) })];

        ConnectionFilter[] filters =
        [
            new(), new() { Text = "mail" }, new() { Text = "БРАУЗЕР" }, new() { Text = "my_apps" }, new() { Text = "%" },
            new() { Text = @"C:\my" }, new() { Text = "2606:" }, new() { Text = "' OR 1=1 --" },
            new() { Ports = [new(80, 80), new(8000, 9000)] }, new() { Protocol = TransportProtocol.Udp },
            new() { Security = SecurityFilter.Encrypted }, new() { Security = SecurityFilter.NotEncrypted },
            new() { OnlyWithoutDomain = true }, new() { SessionId = s2.Id },
            new() { Text = "good ca" }, new() { MinRisk = 20 }, new() { MinRisk = 40 }, new() { MinRisk = 55 },
            .. Enum.GetValues<CertificateFilter>().Select(c => new ConnectionFilter { Certificate = c }),
            new() { Exclude = [Rule(WhitelistKind.Domain, "*.Shop.example")] },
            new() { Exclude = [Rule(WhitelistKind.Program, "БРАУЗЕР.exe"), Rule(WhitelistKind.Program, @"C:\my_apps\x.exe")] },
            new() { Exclude = [Rule(WhitelistKind.Issuer, "good ca"), Rule(WhitelistKind.Issuer, "bad ca")], MinRisk = 10 },
            new() { From = T0.AddSeconds(2), To = T0.AddSeconds(3) }
        ];
        foreach (var f in filters)
        {
            var expected = all.Where(f.Matches).Select(r => (r.SessionId, r.Sequence)).Order();
            var actual = (await Store.QueryAsync(f, 100)).Select(r => (r.SessionId, r.Sequence)).Order();
            Assert.Equal(expected, actual);
        }
    }

    private static WhitelistRule Rule(WhitelistKind kind, string pattern) => WhitelistRule.TryCreate(kind, pattern)!;

    [Fact]
    public async Task Pages_cover_all_records_once()
    {
        var s = await Store.BeginSessionAsync(T0);
        await Store.UpsertAsync([.. Enumerable.Range(1, 25).Select(i => Record(s.Id, i, r => r with { StartedAt = T0.AddSeconds(i / 4) }))]);
        var seen = new List<long>();
        PageCursor? cursor = null;
        while (await Store.QueryAsync(ConnectionFilter.Empty, 10, cursor) is { Count: > 0 } page)
        {
            seen.AddRange(page.Select(r => r.Sequence));
            cursor = PageCursor.After(page[^1]);
        }
        Assert.Equal(Enumerable.Range(1, 25).Reverse().Select(i => (long)i), seen);
    }

    [Fact]
    public async Task Clear_removes_everything_and_store_stays_usable()
    {
        var s = await Store.BeginSessionAsync(T0);
        await Store.UpsertAsync([.. Enumerable.Range(1, 5000).Select(i => Record(s.Id, i))]);
        await Store.SaveCertificateAsync(CertificateInfo.Failed("a.example", 443, T0, "нет ответа"));
        var before = await Store.GetSizeInBytesAsync();

        await Store.ClearAsync();

        Assert.Empty(await Store.GetSessionsAsync());
        Assert.Empty(await Store.QueryAsync(ConnectionFilter.Empty, 10));
        Assert.Empty(await Store.GetCertificatesAsync());
        Assert.True(await Store.GetSizeInBytesAsync() < before);
        var next = await Store.BeginSessionAsync(T0);
        await Store.UpsertAsync([Record(next.Id, 1)]);
        Assert.Single(await Store.QueryAsync(ConnectionFilter.Empty, 10));
    }

    [Fact]
    public async Task Sessions_are_recovered_deleted_and_trimmed()
    {
        var s1 = await Store.BeginSessionAsync(T0);
        var s2 = await Store.BeginSessionAsync(T0.AddDays(5));
        await Store.UpsertAsync([Record(s1.Id, 1, r => r with { IsClosed = true }), Record(s1.Id, 2, r => r with { IsClosed = true }),
            Record(s2.Id, 1, r => r with { StartedAt = T0.AddDays(5), IsClosed = true })]);
        await Store.RecoverOpenSessionsAsync();

        var recovered = (await Store.GetSessionsAsync()).Single(s => s.Id == s1.Id);
        Assert.Equal((T0.AddSeconds(3), 2), (recovered.EndedAt!.Value, recovered.ConnectionCount));

        Assert.Equal(2, await Store.DeleteOlderThanAsync(T0.AddDays(1)));
        Assert.Equal(s2.Id, Assert.Single(await Store.GetSessionsAsync()).Id);

        await Store.DeleteSessionAsync(s2.Id);
        Assert.Empty(await Store.GetSessionsAsync());
        Assert.Empty(await Store.QueryAsync(ConnectionFilter.Empty, 10));
    }
}

public sealed class SqliteStoreTests : StoreTests
{
    private readonly string _directory = Directory.CreateTempSubdirectory("netlogger-test").FullName;

    protected override IConnectionStore Create() => new SqliteConnectionStore(Path.Combine(_directory, "test.db"));

    [Fact]
    public async Task Database_of_first_version_is_upgraded_with_history()
    {
        var path = Path.Combine(_directory, "old.db");
        await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection($"Data Source={path};Pooling=False"))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText =
                """
                CREATE TABLE sessions (id INTEGER PRIMARY KEY AUTOINCREMENT, started_at INTEGER NOT NULL, ended_at INTEGER);
                CREATE TABLE connections (
                    session_id INTEGER NOT NULL, seq INTEGER NOT NULL, started_at INTEGER NOT NULL, last_seen_at INTEGER NOT NULL,
                    is_closed INTEGER NOT NULL, pid INTEGER NOT NULL, process_name TEXT NOT NULL, process_path TEXT,
                    protocol INTEGER NOT NULL, direction INTEGER NOT NULL, local_address TEXT NOT NULL, local_port INTEGER NOT NULL,
                    remote_address TEXT NOT NULL, remote_port INTEGER NOT NULL, domain TEXT, domain_source INTEGER NOT NULL,
                    security TEXT, bytes_sent INTEGER NOT NULL, bytes_received INTEGER NOT NULL,
                    PRIMARY KEY (session_id, seq)) WITHOUT ROWID;
                INSERT INTO sessions VALUES (1, 1000, 2000);
                INSERT INTO connections VALUES (1,1,1000,2000,1,5,'old.exe',NULL,6,1,'10.0.0.1',1,'1.2.3.4',443,'old.example',2,'TLS 1.3',1,2);
                """;
            await command.ExecuteNonQueryAsync();
        }
        await using var store = new SqliteConnectionStore(path);
        await store.InitializeAsync();
        Assert.Equal("old.example", Assert.Single(await store.QueryAsync(ConnectionFilter.Empty, 10)).Domain);
        await store.UpsertAsync([Record(1, 2)]);
    }

    public override async Task DisposeAsync()
    {
        await base.DisposeAsync();
        Directory.Delete(_directory, true);
    }
}

/// <summary>Нужен отдельный тестовый сервер: NETLOGGER_TEST_PG_PORT и NETLOGGER_TEST_PG_PASSWORD (пользователь postgres).</summary>
[Trait("Requires", "Postgres")]
public sealed class PostgresStoreTests : StoreTests
{
    protected override IConnectionStore Create() => new PostgresConnectionStore(new PostgresOptions(
        "127.0.0.1", int.Parse(Variable("NETLOGGER_TEST_PG_PORT")), $"netlogger_test_{Guid.NewGuid():N}", "postgres",
        Variable("NETLOGGER_TEST_PG_PASSWORD")));

    private static string Variable(string name) => Environment.GetEnvironmentVariable(name)
        ?? throw new InvalidOperationException($"Задайте {name} или исключите тесты: --filter Requires!=Postgres");
}
