using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetLogger.App.Services;
using NetLogger.Core;

namespace NetLogger.App.ViewModels;

public sealed record WhitelistItem(WhitelistRule Rule)
{
    public string Kind => WhitelistViewModel.KindNames[(int)Rule.Kind];
    public string Pattern => Rule.Pattern;
}

public sealed partial class WhitelistViewModel(IReadOnlyList<WhitelistRule> rules, DialogService dialogs) : ObservableObject
{
    public static readonly string[] KindNames = ["Домен", "Программа", "Издатель"];

    public string[] KindOptions => KindNames;
    public ObservableCollection<WhitelistItem> Rules { get; } = new(rules.Select(r => new WhitelistItem(r)));

    [ObservableProperty] private int _kindIndex;
    [ObservableProperty] private string _pattern = "";

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RemoveCommand))]
    private WhitelistItem? _selected;

    [RelayCommand]
    private void Add()
    {
        if (WhitelistRule.TryCreate((WhitelistKind)KindIndex, Pattern) is not { } rule)
        {
            dialogs.Error(KindIndex == 0 ? "Укажите домен вида example.com, без адреса страницы." : "Значение не заполнено.");
            return;
        }
        var item = new WhitelistItem(rule);
        if (!Rules.Contains(item)) Rules.Add(item);
        Pattern = "";
    }

    private bool CanRemove => Selected is not null;

    [RelayCommand(CanExecute = nameof(CanRemove))]
    private void Remove() => Rules.Remove(Selected!);
}
