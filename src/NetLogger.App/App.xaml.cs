using System.Windows;
using NetLogger.App.Services;
using NetLogger.App.ViewModels;
using NetLogger.App.Views;
using NetLogger.Capture;

namespace NetLogger.App;

public partial class App : Application
{
    private Mutex? _instance;

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        // Вторая копия остановила бы сессию захвата первой.
        _instance = new Mutex(true, @"Local\NetLogger", out var isFirst);
        if (!isFirst)
        {
            MessageBox.Show("NetLogger уже запущен.", "NetLogger", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        DispatcherUnhandledException += (_, args) =>
        {
            args.Handled = true;
            MessageBox.Show(args.Exception.Message, "NetLogger", MessageBoxButton.OK, MessageBoxImage.Error);
        };

        var viewModel = new MainViewModel(new SettingsStore(AppPaths.Settings), new DialogService(),
            (settings, processes) => [new EtwCaptureSource(processes, settings.IncludeLoopback), new NpcapTlsSource()],
            new TlsCertificateProbe(), new AuthenticodeVerifier());
        new MainWindow(viewModel).Show();
        await viewModel.InitializeAsync();
    }
}
