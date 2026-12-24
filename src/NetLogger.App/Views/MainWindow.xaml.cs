using System.ComponentModel;
using System.Windows;
using NetLogger.App.ViewModels;

namespace NetLogger.App.Views;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _canClose;
    private bool _closing;

    public MainWindow(MainViewModel viewModel)
    {
        InitializeComponent();
        DataContext = _viewModel = viewModel;
    }

    protected override async void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (_canClose) return;
        // Сначала сохраняем текущий период, затем закрываем окно.
        e.Cancel = true;
        if (_closing) return;
        _closing = true;
        IsEnabled = false;
        _canClose = await _viewModel.ShutdownAsync();
        _closing = false;
        IsEnabled = true;
        if (_canClose) _ = Dispatcher.InvokeAsync(Close);
    }
}
