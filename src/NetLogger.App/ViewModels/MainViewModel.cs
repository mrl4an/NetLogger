using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogger.App.Services;
using NetLogger.Capture;
using NetLogger.Core;

namespace NetLogger.App.ViewModels;

public delegate IReadOnlyList<ICaptureSource> CaptureSourceFactory(AppSettings settings, ProcessResolver processes);

public sealed partial class MainViewModel : ObservableObject
{
    private const int PageSize = 1000;
    private const int MaxLiveRows = 5000;

    private readonly SettingsStore _settingsStore;
    private readonly DialogService _dialogs;
    private readonly CaptureSourceFactory _createSources;
    private readonly ICertificateProbe _certificateProbe;
    private readonly RiskAssessor _risk;
    private readonly DispatcherTimer _filterDelay = new() { Interval = TimeSpan.FromMilliseconds(300) };
    private readonly DispatcherTimer _housekeeping = new() { Interval = TimeSpan.FromSeconds(10) };
    private readonly Dictionary<(long, long), ConnectionRow> _index = [];
    private readonly List<ConnectionRecord> _arrivedDuringReload = [];
    private AppSettings _settings = new();
    private IConnectionStore? _store;
    private CaptureEngine? _engine;
    private CertificateMonitor? _certificates;
    private ConnectionFilter _filter = ConnectionFilter.Empty;
    private CancellationTokenSource? _reload;
    private DateTime _lastRetention;

    public MainViewModel(SettingsStore settingsStore, DialogService dialogs,
        CaptureSourceFactory createSources, ICertificateProbe certificateProbe, ISignatureVerifier signatures)
    {
        _certificateProbe = certificateProbe;
        _risk = new RiskAssessor(signatures);
        _createSources = createSources;
        _settingsStore = settingsStore;
        _dialogs = dialogs;
        _selectedSession = Sessions[0];
        _filterDelay.Tick += async (_, _) => { _filterDelay.Stop(); await ReloadAsync(); };
        _housekeeping.Tick += async (_, _) => await HousekeepAsync();
    }

    public ObservableCollection<SessionItem> Sessions { get; } = [new(null, false)];
    public string[] ProtocolOptions { get; } = ["TCP и UDP", "TCP", "UDP"];
    public string[] SecurityOptions { get; } = ["Любое", "TLS / QUIC", "Без шифрования"];
    public string[] ViewOptions { get; } = ["Все", "Подозрительные", "Без доверенных"];
    public string[] CertificateOptions { get; } = ["Любой", "Let's Encrypt", "Кроме Let's Encrypt", "Недействительный", "Не проверен"];

    [ObservableProperty] private string _searchText = "";
    [ObservableProperty] private string _portText = "";
    [ObservableProperty] private bool _isPortInvalid;
    [ObservableProperty] private int _protocolIndex;
    [ObservableProperty] private int _securityIndex;
    [ObservableProperty] private bool _onlyWithoutDomain;
    [ObservableProperty] private int _viewIndex;
    [ObservableProperty] private int _certificateIndex;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(TrustDomainCommand), nameof(TrustProgramCommand), nameof(TrustIssuerCommand))]
    private ConnectionRow? _selectedRow;
    [ObservableProperty] private DateTime? _fromDate;
    [ObservableProperty] private DateTime? _toDate;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(DeleteSessionCommand))]
    private SessionItem? _selectedSession;

    /// <summary>При каждой загрузке заменяется целиком, чтобы таблица открывалась с новых записей.</summary>
    [ObservableProperty] private RowCollection _rows = new([]);
    [ObservableProperty] private bool _hasMore;
    [ObservableProperty] private string _status = "Подготовка базы…";
    [ObservableProperty] private string _storageStatus = "";
    [ObservableProperty] private string? _warning;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RecordButtonText), nameof(RecordStateText))]
    [NotifyCanExecuteChangedFor(nameof(DeleteSessionCommand))]
    private bool _isRecording;

    public string RecordButtonText => IsRecording ? "⏸  Пауза" : "⏺  Начать запись";
    public string RecordStateText => IsRecording ? "Идёт запись" : "Запись не идёт";

    public async Task InitializeAsync()
    {
        try { _settings = _settingsStore.Load(); }
        catch (Exception ex) { _dialogs.Error($"Настройки не прочитаны, использую стандартные.\n{ex.Message}"); }

        if (await OpenStoreAsync(_settings) && _settings.RecordOnStartup) await ToggleRecordingAsync();
        _housekeeping.Start();
    }

    /// <summary>Возвращает false, если сохранить последние данные не удалось и пользователь решил остаться.</summary>
    public async Task<bool> ShutdownAsync()
    {
        _housekeeping.Stop();
        try
        {
            await CloseStoreAsync();
            return true;
        }
        catch (Exception ex)
        {
            if (_dialogs.Confirm($"Последние данные не сохранены: {ex.Message}\n\nВсё равно выйти?")) return true;
            _housekeeping.Start();
            return false;
        }
    }

    [RelayCommand]
    private async Task ToggleRecordingAsync()
    {
        if (_engine is not { } engine)
        {
            _dialogs.Error("База данных недоступна. Проверьте настройки хранилища.");
            return;
        }
        try
        {
            if (engine.IsRecording)
            {
                Status = "Сохраняю период…";
                await engine.PauseAsync();
                Warning = null;
            }
            else
            {
                var warnings = await engine.StartAsync();
                Warning = warnings.Count > 0 ? string.Join("; ", warnings) : null;
            }
        }
        catch (Exception ex) { _dialogs.Error(ex.Message); }

        IsRecording = engine.IsRecording;
        await RefreshSessionsAsync();
        UpdateStatus();
    }

    [RelayCommand]
    private async Task LoadMoreAsync()
    {
        if (_store is null || Rows.Count == 0 || _reload is not null) return;
        // Строки добавлены по убыванию времени, поэтому последняя и есть граница.
        var page = await _store.QueryAsync(_filter, PageSize, PageCursor.After(Rows[^1].Record));
        Rows.AddRange(IndexNew(page));
        HasMore = page.Count == PageSize;
        UpdateStatus();
    }

    [RelayCommand]
    private void ResetFilters()
    {
        SearchText = PortText = "";
        ProtocolIndex = SecurityIndex = ViewIndex = CertificateIndex = 0;
        OnlyWithoutDomain = false;
        FromDate = ToDate = null;
        SelectedSession = Sessions[0];
    }

    [RelayCommand]
    private async Task ExportAsync()
    {
        if (_store is null || _dialogs.AskCsvPath($"netlogger-{DateTime.Now:yyyy-MM-dd-HHmm}.csv") is not { } path) return;
        try
        {
            Status = "Экспорт…";
            var count = await Task.Run(() => CsvExporter.ExportAsync(_store, _filter, path));
            Status = $"Экспортировано записей: {count:N0}";
        }
        catch (Exception ex)
        {
            UpdateStatus();
            _dialogs.Error($"Экспорт не выполнен: {ex.Message}");
        }
    }

    private bool CanTrustDomain => SelectedRow?.Domain is not null;
    private bool CanTrustProgram => SelectedRow is not null;
    private bool CanTrustIssuer => SelectedRow?.Issuer is not null;

    [RelayCommand(CanExecute = nameof(CanTrustDomain))]
    private Task TrustDomainAsync() => TrustAsync(WhitelistKind.Domain, SelectedRow?.Domain);

    [RelayCommand(CanExecute = nameof(CanTrustProgram))]
    private Task TrustProgramAsync() =>
        TrustAsync(WhitelistKind.Program, SelectedRow?.Record.ProcessPath ?? SelectedRow?.Record.ProcessName);

    [RelayCommand(CanExecute = nameof(CanTrustIssuer))]
    private Task TrustIssuerAsync() => TrustAsync(WhitelistKind.Issuer, SelectedRow?.Issuer);

    [RelayCommand]
    private async Task OpenWhitelistAsync()
    {
        if (_dialogs.EditWhitelist(_settings.Whitelist) is { } rules) await SaveWhitelistAsync(rules);
    }

    private async Task TrustAsync(WhitelistKind kind, string? value)
    {
        if (WhitelistRule.TryCreate(kind, value) is not { } rule)
        {
            _dialogs.Error($"Из «{value}» нельзя составить правило.");
            return;
        }
        if (!_settings.Whitelist.Contains(rule)) await SaveWhitelistAsync([.. _settings.Whitelist, rule]);
    }

    private async Task SaveWhitelistAsync(IReadOnlyList<WhitelistRule> rules)
    {
        var updated = _settings with { Whitelist = rules };
        try { _settingsStore.Save(updated); }
        catch (Exception ex)
        {
            _dialogs.Error($"Вайтлист не сохранён: {ex.Message}");
            return;
        }
        _settings = updated;
        // Строки меняются на месте, чтобы не сбивать прокрутку и выбор.
        _filter = _filter with { Exclude = ViewIndex > 0 ? rules : [] };
        foreach (var row in Rows.ToList())
        {
            if (_filter.Matches(row.Record)) row.Update(row.Record, IsTrusted(row.Record));
            else RemoveRow(row);
        }
        // После удаления правила скрытые строки должны вернуться.
        if (ViewIndex > 0) await ReloadAsync();
        UpdateStatus();
    }

    private bool IsTrusted(ConnectionRecord record) => _settings.Whitelist.Any(rule => rule.Matches(record));

    private bool CanDeleteSession => SelectedSession is { Session: not null, IsCurrent: false };

    [RelayCommand(CanExecute = nameof(CanDeleteSession))]
    private async Task DeleteSessionAsync()
    {
        if (_store is null || SelectedSession is not { Session: { } session } item) return;
        if (!_dialogs.Confirm($"Удалить период {item} без возможности восстановления?")) return;
        try { await _store.DeleteSessionAsync(session.Id); }
        catch (Exception ex) { _dialogs.Error($"Период не удалён: {ex.Message}"); }
        SelectedSession = Sessions[0];
        await RefreshSessionsAsync();
        await ReloadAsync();
    }

    [RelayCommand]
    private async Task ClearHistoryAsync()
    {
        if (_store is null) return;
        var question = "Удалить всю историю: все периоды, соединения и сведения о сертификатах? Восстановить их будет нельзя.\n\n" +
                       "Вайтлист и настройки останутся.";
        if (IsRecording) question += " Запись продолжится в новом периоде.";
        if (_dialogs.Confirm(question)) await ClearAllAsync();
    }

    /// <summary>Очищает базу без вопроса; идущая запись прерывается и начинается заново.</summary>
    public async Task ClearAllAsync()
    {
        if (_store is not { } store || _engine is not { } engine) return;
        var wasRecording = engine.IsRecording;
        try
        {
            Status = "Очищаю историю…";
            await engine.PauseAsync();
            await Task.Run(() => store.ClearAsync());
            _certificates?.Forget();
        }
        catch (Exception ex) { _dialogs.Error($"История не очищена: {ex.Message}"); }

        IsRecording = engine.IsRecording;
        SelectedSession = Sessions[0];
        await RefreshSessionsAsync();
        await ReloadAsync();
        await HousekeepAsync();
        if (wasRecording && !IsRecording) await ToggleRecordingAsync();
    }

    [RelayCommand]
    private async Task OpenSettingsAsync()
    {
        if (_dialogs.EditSettings(_settings) is not { } updated) return;
        var wasRecording = IsRecording;
        try { await CloseStoreAsync(); }
        catch (Exception ex)
        {
            _dialogs.Error($"Последние данные не сохранены, настройки не изменены: {ex.Message}");
            IsRecording = _engine?.IsRecording == true;
            return;
        }

        if (await OpenStoreAsync(updated)) _settingsStore.Save(updated);
        else await OpenStoreAsync(_settings);

        if (wasRecording && _engine is not null) await ToggleRecordingAsync();
    }

    private async Task<bool> OpenStoreAsync(AppSettings settings)
    {
        var store = settings.CreateStore();
        CertificateMonitor? certificates = null;
        try
        {
            await Task.Run(async () =>
            {
                await store.InitializeAsync();
                await store.RecoverOpenSessionsAsync();
            });
            if (settings.CheckCertificates)
            {
                certificates = new CertificateMonitor(store, _certificateProbe, () => _engine?.IsRecording == true);
                await certificates.LoadAsync();
            }
        }
        catch (Exception ex)
        {
            if (certificates is not null) await certificates.DisposeAsync();
            await store.DisposeAsync();
            Status = "База данных недоступна";
            _dialogs.Error($"Не удалось открыть базу данных: {ex.Message}");
            return false;
        }

        _store = store;
        _settings = settings;
        var processes = new ProcessResolver();
        _engine = new CaptureEngine(
            () => _createSources(settings, processes), store, processes, _risk);
        _certificates = certificates;
        if (certificates is not null) certificates.Checked += OnCertificateChecked;
        _engine.RecordsSaved += OnRecordsSaved;
        _engine.StoreStatusChanged += OnStoreStatusChanged;
        _lastRetention = default;
        SelectedSession = Sessions[0];
        await RefreshSessionsAsync();
        await ReloadAsync();
        await HousekeepAsync();
        return true;
    }

    private async Task CloseStoreAsync()
    {
        if (_engine is { } engine)
        {
            await engine.DisposeAsync();
            engine.RecordsSaved -= OnRecordsSaved;
            engine.StoreStatusChanged -= OnStoreStatusChanged;
            _engine = null;
            IsRecording = false;
        }
        if (_certificates is { } certificates)
        {
            _certificates = null;
            certificates.Checked -= OnCertificateChecked;
            await certificates.DisposeAsync();
        }
        if (_store is { } store)
        {
            _store = null;
            await store.DisposeAsync();
        }
    }

    protected override void OnPropertyChanged(PropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.PropertyName is nameof(SearchText) or nameof(PortText) or nameof(ProtocolIndex) or nameof(SecurityIndex)
            or nameof(OnlyWithoutDomain) or nameof(ViewIndex) or nameof(CertificateIndex) or nameof(FromDate) or nameof(ToDate) or nameof(SelectedSession))
        {
            _filterDelay.Stop();
            _filterDelay.Start();
        }
    }

    private async Task ReloadAsync()
    {
        if (_store is not { } store) return;
        IsPortInvalid = !ConnectionFilter.TryParsePorts(PortText, out var ports);
        if (IsPortInvalid) return;

        _reload?.Cancel();
        var reload = _reload = new CancellationTokenSource();
        _filter = new ConnectionFilter
        {
            Text = SearchText, Ports = ports,
            Protocol = ProtocolIndex switch { 1 => TransportProtocol.Tcp, 2 => TransportProtocol.Udp, _ => null },
            Security = (SecurityFilter)SecurityIndex,
            OnlyWithoutDomain = OnlyWithoutDomain,
            Certificate = (CertificateFilter)CertificateIndex,
            MinRisk = ViewIndex == 1 ? Risk.AttentionScore : 0,
            Exclude = ViewIndex > 0 ? _settings.Whitelist : [],
            SessionId = SelectedSession?.Session?.Id,
            From = FromDate is { } from ? new DateTimeOffset(from.Date) : null,
            To = ToDate is { } to ? new DateTimeOffset(to.Date.AddDays(1)) : null
        };
        try
        {
            var filter = _filter;
            var records = await Task.Run(() => store.QueryAsync(filter, PageSize, ct: reload.Token));
            if (_reload != reload) return;
            _index.Clear();
            Rows = new RowCollection(IndexNew(records));
            HasMore = records.Count == PageSize;
        }
        catch (Exception) when (_reload != reload) { return; }
        catch (Exception ex) { Warning = $"Чтение базы: {ex.Message}"; }

        _reload = null;
        var arrived = _arrivedDuringReload.ToList();
        _arrivedDuringReload.Clear();
        ApplyRecords(arrived);
        UpdateStatus();
    }

    private void OnRecordsSaved(IReadOnlyList<ConnectionRecord> records)
    {
        if (_certificates is { } certificates)
        {
            certificates.Observe(records);
            records = [.. records.Select(certificates.Enrich)];
        }
        Show(records);
    }

    private void OnCertificateChecked(CertificateInfo certificate, IReadOnlyList<ConnectionRecord> waiting) =>
        Application.Current?.Dispatcher.InvokeAsync(() =>
        {
            // У показанных строк данные могли обновиться, пока шла проверка, поэтому меняется только сертификат.
            var shown = Rows.Select(r => r.Record)
                .Where(r => r.Domain == certificate.Host && r.RemotePort == certificate.Port)
                .Select(r => r with { Certificate = certificate }).ToList();
            var keys = shown.Select(r => (r.SessionId, r.Sequence)).ToHashSet();
            Show([.. shown, .. waiting.Where(r => !keys.Contains((r.SessionId, r.Sequence)))]);
        });

    private void Show(IReadOnlyList<ConnectionRecord> records) =>
        Application.Current?.Dispatcher.InvokeAsync(() =>
        {
            // Ответ базы мог быть получен раньше этих изменений, поэтому применяем их после перезагрузки.
            if (_reload is not null) _arrivedDuringReload.AddRange(records);
            else ApplyRecords(records);
            UpdateStatus();
        });

    private void OnStoreStatusChanged(Exception? error) =>
        Application.Current?.Dispatcher.InvokeAsync(() =>
            Warning = error is null ? null : $"База недоступна, данные накапливаются в памяти: {error.Message}");

    private void ApplyRecords(IReadOnlyList<ConnectionRecord> records)
    {
        foreach (var record in records.OrderBy(r => r.StartedAt).ThenBy(r => r.Sequence))
        {
            var matches = _filter.Matches(record);
            if (_index.TryGetValue((record.SessionId, record.Sequence), out var row))
            {
                if (matches) row.Update(record, IsTrusted(record));
                else RemoveRow(row);
                continue;
            }
            if (!matches) continue;
            var position = 0;
            while (position < Rows.Count && IsNewer(Rows[position].Record, record)) position++;
            // Более старые записи появятся при подгрузке следующей страницы.
            if (position == Rows.Count && HasMore) continue;
            AddRow(record, position);
        }
        while (Rows.Count > MaxLiveRows && IsRecording)
        {
            RemoveRow(Rows[^1]);
            HasMore = true;
        }
    }

    private static bool IsNewer(ConnectionRecord a, ConnectionRecord b) =>
        (a.StartedAt.ToUnixTimeMilliseconds(), a.SessionId, a.Sequence)
        .CompareTo((b.StartedAt.ToUnixTimeMilliseconds(), b.SessionId, b.Sequence)) > 0;

    private List<ConnectionRow> IndexNew(IEnumerable<ConnectionRecord> records)
    {
        var rows = new List<ConnectionRow>();
        foreach (var record in records)
        {
            var row = new ConnectionRow(record, IsTrusted(record));
            if (_index.TryAdd((record.SessionId, record.Sequence), row)) rows.Add(row);
        }
        return rows;
    }

    private void AddRow(ConnectionRecord record, int position)
    {
        var row = new ConnectionRow(record, IsTrusted(record));
        if (_index.TryAdd((record.SessionId, record.Sequence), row)) Rows.Insert(position, row);
    }

    private void RemoveRow(ConnectionRow row)
    {
        _index.Remove((row.Record.SessionId, row.Record.Sequence));
        Rows.Remove(row);
    }

    private async Task RefreshSessionsAsync()
    {
        if (_store is not { } store) return;
        try
        {
            var sessions = await Task.Run(() => store.GetSessionsAsync());
            var selected = SelectedSession?.Session?.Id;
            var current = _engine?.CurrentSession?.Id;
            Sessions.Clear();
            Sessions.Add(new SessionItem(null, false));
            foreach (var s in sessions) Sessions.Add(new SessionItem(s, s.Id == current));
            SelectedSession = Sessions.FirstOrDefault(s => s.Session?.Id == selected) ?? Sessions[0];
        }
        catch (Exception ex) { Warning = $"Чтение периодов: {ex.Message}"; }
    }

    private async Task HousekeepAsync()
    {
        if (_store is not { } store) return;
        try
        {
            if (_settings.RetentionDays > 0 && DateTime.Now - _lastRetention > TimeSpan.FromHours(1))
            {
                _lastRetention = DateTime.Now;
                var threshold = DateTimeOffset.Now.AddDays(-_settings.RetentionDays);
                if (await Task.Run(() => store.DeleteOlderThanAsync(threshold)) > 0)
                {
                    await RefreshSessionsAsync();
                    await ReloadAsync();
                }
            }
            var size = await Task.Run(() => store.GetSizeInBytesAsync());
            var kind = store is Storage.PostgresConnectionStore ? "PostgreSQL" : "SQLite";
            StorageStatus = $"{kind}: {ConnectionRow.FormatBytes(size)}";
        }
        catch (Exception ex) { StorageStatus = $"База: {ex.Message}"; }
    }

    private void UpdateStatus()
    {
        var text = $"Показано: {Rows.Count:N0}{(HasMore ? "+" : "")}";
        if (_engine is { } engine)
        {
            if (engine.LostEvents > 0) text += $"   Потеряно событий: {engine.LostEvents:N0}";
            if (engine.DroppedRecords > 0) text += $"   Не сохранено записей: {engine.DroppedRecords:N0}";
        }
        Status = text;
    }
}
