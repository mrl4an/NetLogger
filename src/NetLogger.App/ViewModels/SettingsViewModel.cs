using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogger.App.Services;

namespace NetLogger.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject
{
    private readonly AppSettings _original;
    private readonly DialogService _dialogs;

    public SettingsViewModel(AppSettings settings, DialogService dialogs)
    {
        _original = settings;
        _dialogs = dialogs;
        _usePostgres = settings.Storage == StorageKind.Postgres;
        _host = settings.PostgresHost;
        _port = settings.PostgresPort.ToString();
        _database = settings.PostgresDatabase;
        _user = settings.PostgresUser;
        Password = settings.PostgresPassword;
        _retentionDays = settings.RetentionDays.ToString();
        _includeLoopback = settings.IncludeLoopback;
        _recordOnStartup = settings.RecordOnStartup;
        _checkCertificates = settings.CheckCertificates;
        RefreshService();
    }

    public string SqlitePath => AppPaths.Database;

    /// <summary>Передаётся из PasswordBox, который не поддерживает привязку.</summary>
    public string Password { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(UseSqlite))]
    private bool _usePostgres;

    public bool UseSqlite
    {
        get => !UsePostgres;
        set => UsePostgres = !value;
    }

    [ObservableProperty] private string _host;
    [ObservableProperty] private string _port;
    [ObservableProperty] private string _database;
    [ObservableProperty] private string _user;
    [ObservableProperty] private string _retentionDays;
    [ObservableProperty] private bool _includeLoopback;
    [ObservableProperty] private bool _recordOnStartup;
    [ObservableProperty] private bool _checkCertificates;
    [ObservableProperty] private string _serviceStatus = "";
    [ObservableProperty] private string _testResult = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(StartServiceCommand))]
    private string? _stoppedService;

    public AppSettings ToSettings() => _original with
    {
        Storage = UsePostgres ? StorageKind.Postgres : StorageKind.Sqlite,
        PostgresHost = Host.Trim(), PostgresPort = int.Parse(Port), PostgresDatabase = Database.Trim(),
        PostgresUser = User.Trim(), PostgresPassword = Password,
        RetentionDays = int.Parse(RetentionDays), IncludeLoopback = IncludeLoopback, RecordOnStartup = RecordOnStartup,
        CheckCertificates = CheckCertificates
    };

    public bool Validate()
    {
        string? error = null;
        if (!int.TryParse(Port, out var port) || port is < 1 or > 65535) error = "Порт PostgreSQL: число от 1 до 65535.";
        else if (!int.TryParse(RetentionDays, out var days) || days is < 0 or > 36500) error = "Срок хранения: число дней, 0 – без ограничения.";
        else if (UsePostgres && (string.IsNullOrWhiteSpace(Host) || string.IsNullOrWhiteSpace(Database) || string.IsNullOrWhiteSpace(User)))
            error = "Заполните сервер, базу и пользователя PostgreSQL.";
        if (error is not null) _dialogs.Error(error);
        return error is null;
    }

    [RelayCommand]
    private async Task TestAsync()
    {
        if (!Validate()) return;
        TestResult = "Подключаюсь…";
        try
        {
            await using var store = (ToSettings() with { Storage = StorageKind.Postgres }).CreateStore();
            await store.InitializeAsync();
            TestResult = "Подключение работает, база готова.";
        }
        catch (Exception ex) { TestResult = $"Ошибка: {ex.Message}"; }
    }

    [RelayCommand]
    private void InstallPostgres()
    {
        if (!_dialogs.Confirm("Откроется установщик PostgreSQL (нужен интернет, сотни мегабайт на диске). " +
                              "Запомните пароль пользователя postgres, который зададите в нём: его нужно будет ввести здесь.\n\nПродолжить?")) return;
        PostgresInstaller.LaunchInstaller();
        ServiceStatus = "После установки нажмите «Обновить».";
    }

    private bool CanStartService => StoppedService is not null;

    [RelayCommand(CanExecute = nameof(CanStartService))]
    private async Task StartServiceAsync()
    {
        try { await PostgresInstaller.StartServiceAsync(StoppedService!); }
        catch (Exception ex) { _dialogs.Error($"Служба не запущена: {ex.InnerException?.Message ?? ex.Message}"); }
        RefreshService();
    }

    [RelayCommand]
    private void RefreshService()
    {
        var service = PostgresInstaller.FindService();
        StoppedService = service is { IsRunning: false } ? service.Value.Name : null;
        ServiceStatus = service switch
        {
            null => "На этом компьютере PostgreSQL не найден.",
            { IsRunning: true } s => $"Служба {s.Name} работает.",
            { } s => $"Служба {s.Name} остановлена."
        };
    }
}
