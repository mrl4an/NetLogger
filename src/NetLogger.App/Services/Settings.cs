using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using NetLogger.Core;
using NetLogger.Storage;

namespace NetLogger.App.Services;

public enum StorageKind { Sqlite, Postgres }

public sealed record AppSettings
{
    public StorageKind Storage { get; init; } = StorageKind.Sqlite;
    public string PostgresHost { get; init; } = "localhost";
    public int PostgresPort { get; init; } = 5432;
    public string PostgresDatabase { get; init; } = "netlogger";
    public string PostgresUser { get; init; } = "postgres";

    /// <summary>Пароль, зашифрованный DPAPI для текущего пользователя Windows.</summary>
    public string ProtectedPostgresPassword { get; init; } = "";

    /// <summary>0: хранить без ограничения срока.</summary>
    public int RetentionDays { get; init; }
    public bool IncludeLoopback { get; init; }
    public bool RecordOnStartup { get; init; }
    public bool CheckCertificates { get; init; } = true;
    public IReadOnlyList<WhitelistRule> Whitelist { get; init; } = [];

    [JsonIgnore]
    public string PostgresPassword
    {
        get
        {
            if (ProtectedPostgresPassword.Length == 0) return "";
            try
            {
                return Encoding.UTF8.GetString(ProtectedData.Unprotect(
                    Convert.FromBase64String(ProtectedPostgresPassword), null, DataProtectionScope.CurrentUser));
            }
            catch (Exception ex) when (ex is CryptographicException or FormatException)
            {
                return ""; // настройки перенесены с другого компьютера
            }
        }
        init => ProtectedPostgresPassword = value.Length == 0 ? "" : Convert.ToBase64String(
            ProtectedData.Protect(Encoding.UTF8.GetBytes(value), null, DataProtectionScope.CurrentUser));
    }

    public IConnectionStore CreateStore() => Storage == StorageKind.Postgres
        ? new PostgresConnectionStore(new PostgresOptions(
            PostgresHost, PostgresPort, PostgresDatabase, PostgresUser, PostgresPassword))
        : new SqliteConnectionStore(AppPaths.Database);
}

public static class AppPaths
{
    private static readonly string Root = Environment.GetEnvironmentVariable("NETLOGGER_DATA")
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NetLogger");

    public static string Settings => Path.Combine(Root, "settings.json");
    public static string Database => Path.Combine(Root, "netlogger.db");
}

public sealed class SettingsStore(string path)
{
    private static readonly JsonSerializerOptions Json =
        new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };

    public AppSettings Load() => File.Exists(path)
        ? JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), Json) ?? new AppSettings()
        : new AppSettings();

    public void Save(AppSettings settings)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(settings, Json));
    }
}
