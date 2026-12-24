using System.Windows;
using NetLogger.App.ViewModels;

namespace NetLogger.App.Views;

public partial class WhitelistWindow : Window
{
    public WhitelistWindow(WhitelistViewModel viewModel)
    {
        InitializeComponent();
        DataContext = viewModel;
    }

    private void OnSave(object sender, RoutedEventArgs e) => DialogResult = true;
}
