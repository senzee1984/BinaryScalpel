using System.Collections.ObjectModel;
using System.Collections.Specialized;
using System.ComponentModel;

namespace BinaryScalpel.Desktop.Models;

public sealed class BatchObservableCollection<T> : ObservableCollection<T>
{
    public void ReplaceAll(IEnumerable<T> values)
    {
        var replacement = values.ToArray();
        CheckReentrancy();
        Items.Clear();
        foreach (T item in replacement) Items.Add(item);
        OnPropertyChanged(new PropertyChangedEventArgs(nameof(Count)));
        OnPropertyChanged(new PropertyChangedEventArgs("Item[]"));
        OnCollectionChanged(new NotifyCollectionChangedEventArgs(NotifyCollectionChangedAction.Reset));
    }
}
