using System.Collections.ObjectModel;
using System.Collections.Specialized;

namespace NetLogger.App.ViewModels;

public sealed class RowCollection(IEnumerable<ConnectionRow> rows) : ObservableCollection<ConnectionRow>(rows)
{
    /// <summary>Добавляет страницу одним уведомлением: при поштучном добавлении DataGrid сбивает прокрутку.</summary>
    public void AddRange(IEnumerable<ConnectionRow> items)
    {
        foreach (var item in items) Items.Add(item);
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
