using System.Windows;
using Microsoft.Win32;
using NetLogger.App.ViewModels;
using NetLogger.App.Views;
using NetLogger.Core;

namespace NetLogger.App.Services;

public sealed class DialogService
{
    public void Error(string message) => Show(message, MessageBoxButton.OK, MessageBoxImage.Error);

    public bool Confirm(string message) =>
        Show(message, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes;

    public string? AskCsvPath(string suggestedName)
    {
        var dialog = new SaveFileDialog { Filter = "CSV|*.csv", FileName = suggestedName };
        return dialog.ShowDialog(Application.Current.MainWindow) == true ? dialog.FileName : null;
    }

    public AppSettings? EditSettings(AppSettings current)
    {
        var viewModel = new SettingsViewModel(current, this);
        var window = new SettingsWindow(viewModel) { Owner = Application.Current.MainWindow };
        return window.ShowDialog() == true ? viewModel.ToSettings() : null;
    }

    public IReadOnlyList<WhitelistRule>? EditWhitelist(IReadOnlyList<WhitelistRule> current)
    {
        var viewModel = new WhitelistViewModel(current, this);
        var window = new WhitelistWindow(viewModel) { Owner = Application.Current.MainWindow };
        return window.ShowDialog() == true ? [.. viewModel.Rules.Select(r => r.Rule)] : null;
    }

    private static MessageBoxResult Show(string message, MessageBoxButton buttons, MessageBoxImage image) =>
        MessageBox.Show(message, "NetLogger", buttons, image);
}
