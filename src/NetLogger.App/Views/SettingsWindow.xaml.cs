using System.Windows;
using NetLogger.App.ViewModels;

namespace NetLogger.App.Views;

public partial class SettingsWindow : Window
{
    private readonly SettingsViewModel _viewModel;

    public SettingsWindow(SettingsViewModel viewModel)
    {
        InitializeComponent();
        DataContext = _viewModel = viewModel;
        PasswordInput.Password = viewModel.Password;
    }

    private void OnPasswordChanged(object sender, RoutedEventArgs e) => _viewModel.Password = PasswordInput.Password;

    private void OnSave(object sender, RoutedEventArgs e)
    {
        if (_viewModel.Validate()) DialogResult = true;
    }
}
