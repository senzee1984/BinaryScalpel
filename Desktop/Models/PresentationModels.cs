using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Input;

namespace BinaryScalpel.Desktop.Models;

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string name = "")
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value; Raise(name); return true;
    }
    public void Raise([CallerMemberName] string name = "") => PropertyChanged?.Invoke(this, new(name));
}

public sealed class ActionCommand(Action action, Func<bool>? canExecute = null) : ICommand
{
    public bool CanExecute(object? parameter) => canExecute?.Invoke() ?? true;
    public void Execute(object? parameter) => action();
    public event EventHandler? CanExecuteChanged;
    public void Refresh() => CanExecuteChanged?.Invoke(this, EventArgs.Empty);
}

public sealed record InstructionRow(uint Rva, string Address, string Bytes, string Mnemonic,
    string Operands, string Annotation, bool IsInsertion = false);
public sealed record HexRow(string Address, string Bytes, string Text);
public sealed record SectionRow(string Name, string Address, string VirtualSize, string RawSize, string Permissions);
public sealed record ReferenceRow(string Kind, string Location, string Target, string NewTarget, string Delta, uint LocationRva);
public sealed record ChangeRow(string Offset, string Before, string After, string Description);
public sealed record NarrativeStep(string Number, string Title, string Detail);
public sealed record ZoneRow(string Number, string Range, string Shift, string Absorbed, string Remaining,
    string Explanation, double Fraction, uint Rva);
public sealed record ActivityRow(string Time, string Title, string Detail);
public sealed record FactRow(string Label, string Value);
public sealed record CaveOption(Services.Placement? Placement)
{
    public static CaveOption Automatic { get; } = new((Services.Placement?)null);
    public string Label => Placement?.Label ?? "Automatic · largest eligible";
}
