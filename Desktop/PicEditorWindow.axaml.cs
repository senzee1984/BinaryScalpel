using Avalonia.Controls;
using Avalonia.Interactivity;
using BinaryScalpel.Desktop.Services;

namespace BinaryScalpel.Desktop;

public partial class PicEditorWindow : Window
{
    private readonly BinaryDocument _document = null!;
    private readonly InsertionMethod _method;
    private readonly uint _insertion;
    private readonly string? _sectionName;
    private readonly uint? _caveRva;
    private readonly CancellationTokenSource _lifetime = new();
    private bool _compiling;
    public string Source => SourceBox.Text ?? "";
    public PicEditorWindow() { InitializeComponent(); }
    public PicEditorWindow(BinaryDocument document, InsertionMethod method, uint insertion, string source, string? sectionName = null, uint? caveRva = null) : this()
    {
        _document = document; _method = method; _insertion = insertion;
        _sectionName = sectionName; _caveRva = caveRva;
        ImportList.ItemsSource = PicAssembler.Imports(document);
        SourceBox.Text = string.IsNullOrWhiteSpace(source) ? PicAssembler.Template(document, false) : source;
        Closed += (_, _) => _lifetime.Cancel();
    }
    private void SourceChanged(object? sender, TextChangedEventArgs e)
    { if (CompileStatus is not null) CompileStatus.Text = "Source changed. Compile to refresh diagnostics."; }
    private void AlignedTemplate(object? sender, RoutedEventArgs e) => SetTemplate(false);
    private void MessageTemplate(object? sender, RoutedEventArgs e) => SetTemplate(true);
    private void SetTemplate(bool message)
    {
        try { SourceBox.Text = PicAssembler.Template(_document, message); }
        catch (Exception ex) { CompileStatus.Text = ex.Message; }
    }
    private async void Compile(object? sender, RoutedEventArgs e)
    {
        if (_compiling) return;
        _compiling = true; SourceBox.IsReadOnly = true; CompileButton.IsEnabled = UseButton.IsEnabled = AlignedButton.IsEnabled = MessageButton.IsEnabled = false;
        CompileStatus.Text = "Assembling…";
        try
        {
            var result = await PicAssembler.CompileForEditAsync(_document, Source, _method, _insertion, _lifetime.Token, _sectionName, _caveRva);
            CompileStatus.Text = $"Compiled {result.Bytes.Length:N0} bytes at RVA 0x{result.Rva:X8}.\n" +
                Convert.ToHexString(result.Bytes.AsSpan(0, Math.Min(64, result.Bytes.Length))) + (result.Bytes.Length > 64 ? "…" : "") +
                "\nAnalysis will rebuild at the final placement before export.";
        }
        catch (OperationCanceledException) { }
        catch (Exception ex) { CompileStatus.Text = ex.Message; }
        finally { _compiling = false; SourceBox.IsReadOnly = false; CompileButton.IsEnabled = UseButton.IsEnabled = AlignedButton.IsEnabled = MessageButton.IsEnabled = true; }
    }
    private void CancelEdit(object? sender, RoutedEventArgs e) => Close(false);
    private void UseAssembly(object? sender, RoutedEventArgs e) { if (!_compiling) Close(true); }
}
