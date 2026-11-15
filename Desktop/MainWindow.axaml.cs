using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Styling;
using BinaryScalpel.Desktop.Models;
using BinaryScalpel.Desktop.ViewModels;

namespace BinaryScalpel.Desktop;

public partial class MainWindow : Window
{
    private readonly WorkbenchViewModel _vm = new();
    private static readonly string SettingsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "BinaryScalpel", "desktop.json");
    public MainWindow()
    {
        InitializeComponent();
        DataContext = _vm;
        try
        {
            if (File.Exists(SettingsPath)) _vm.IsDark = JsonSerializer.Deserialize<Preferences>(File.ReadAllText(SettingsPath))?.Dark ?? true;
        }
        catch (Exception) { /* Preferences are optional; never prevent startup. */ }
        ApplyTheme();
        AddHandler(DragDrop.DropEvent, OnDrop);
        AddHandler(DragDrop.DragOverEvent, OnDragOver);
        KeyDown += OnShortcut;
        Opened += OnOpened;
        Closed += (_, _) => _vm.Cancel();
    }

    private async void OnOpened(object? sender, EventArgs e)
    {
        var args = Program.Arguments;
        int file = Array.IndexOf(args, "--file");
        if (args.Contains("--light")) { _vm.IsDark = false; ApplyTheme(); }
        if (args.Contains("--dark")) { _vm.IsDark = true; ApplyTheme(); }
        if (file >= 0 && file + 1 < args.Length) await _vm.OpenAsync(args[file + 1]);
        else if (args.Length == 1 && File.Exists(args[0])) await _vm.OpenAsync(args[0]);
        int bin = Array.IndexOf(args, "--bin");
        if (_vm.HasDocument && bin >= 0 && bin + 1 < args.Length)
        { _vm.PayloadKind = 2; _vm.BinaryPath = args[bin + 1]; }
    }

    private void ApplyTheme() => Application.Current!.RequestedThemeVariant = _vm.IsDark ? ThemeVariant.Dark : ThemeVariant.Light;
    private void ToggleTheme(object? sender, RoutedEventArgs e)
    {
        _vm.IsDark = !_vm.IsDark; ApplyTheme();
        try { Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath)!); File.WriteAllText(SettingsPath, JsonSerializer.Serialize(new Preferences(_vm.IsDark))); }
        catch (Exception) { /* A read-only profile still permits switching the theme in memory. */ }
    }

    private async void OpenFile(object? sender, RoutedEventArgs e) => await PickFileAsync();
    private async Task PickFileAsync()
    {
        if (_vm.IsBusy) return;
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new() {
                Title = "Open a PE binary", AllowMultiple = false,
                FileTypeFilter = [new("Portable executable") { Patterns = ["*.exe", "*.dll", "*.sys"] }, FilePickerFileTypes.All]
            });
            if (files.FirstOrDefault()?.TryGetLocalPath() is { } path) await _vm.OpenAsync(path);
        }
        catch (Exception ex) { _vm.ShowError(ex.Message); }
    }

    private async void ChooseBinary(object? sender, RoutedEventArgs e)
    {
        try
        {
            var files = await StorageProvider.OpenFilePickerAsync(new() {
                Title = "Select raw bytes to insert", AllowMultiple = false,
                FileTypeFilter = [new("Binary data") { Patterns = ["*.bin"] }, FilePickerFileTypes.All]
            });
            if (files.FirstOrDefault()?.TryGetLocalPath() is { } path) _vm.BinaryPath = path;
        }
        catch (Exception ex) { _vm.ShowError(ex.Message); }
    }

    private async void Export(object? sender, RoutedEventArgs e) => await ExportAsync();
    private async Task ExportAsync()
    {
        if (!_vm.CanExport || _vm.Document is null) return;
        try
        {
            var file = await StorageProvider.SaveFilePickerAsync(new() {
                Title = "Export a patched copy", SuggestedFileName = Path.GetFileNameWithoutExtension(_vm.Document.Name) + "_patched" + Path.GetExtension(_vm.Document.Name),
                ShowOverwritePrompt = true, FileTypeChoices = [FilePickerFileTypes.All]
            });
            if (file?.TryGetLocalPath() is { } path) await _vm.ExportAsync(path);
        }
        catch (Exception ex) { _vm.ShowError(ex.Message); }
    }

    private async void SaveReport(object? sender, RoutedEventArgs e)
    {
        if (!_vm.HasAnalysis) return;
        try
        {
            var file = await StorageProvider.SaveFilePickerAsync(new() { Title = "Save analysis report", SuggestedFileName = "BinaryScalpel-analysis.txt", DefaultExtension = "txt", ShowOverwritePrompt = true });
            if (file?.TryGetLocalPath() is { } path)
            {
                if (string.Equals(Path.GetFullPath(path), _vm.Document?.Path, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("The report cannot overwrite the original binary.");
                await File.WriteAllTextAsync(path, _vm.Report); _vm.ReportSaved(path);
            }
        }
        catch (Exception ex) { _vm.ShowError(ex.Message); }
    }

    private void ShowWorkspace(object? sender, RoutedEventArgs e) => _vm.Page = 0;
    private async void OpenPicEditor(object? sender, RoutedEventArgs e)
    {
        if (_vm.Document is null || _vm.IsBusy) return;
        try
        {
            uint rva = _vm.IsInPlace ? Services.WorkbenchService.ParseAddress(_vm.Address, _vm.AddressKind, _vm.Document) : _vm.Document.Analyzer.GetEntryPointRva();
            var editor = new PicEditorWindow(_vm.Document, (Services.InsertionMethod)_vm.Method, rva, _vm.AssemblySource, _vm.SectionName, _vm.SelectedCaveRva);
            if (await editor.ShowDialog<bool>(this)) { _vm.AssemblySource = editor.Source; _vm.PayloadKind = 3; }
        }
        catch (Exception ex) { _vm.ShowError(ex.Message); }
    }
    private void ShowPlan(object? sender, RoutedEventArgs e) => _vm.Page = 1;
    private void ShowReport(object? sender, RoutedEventArgs e) => _vm.Page = 2;
    private void ShowPreview(object? sender, RoutedEventArgs e) { _vm.Page = 0; _vm.CodeTab = 3; }
    private void UseEntryPoint(object? sender, RoutedEventArgs e) => _vm.UseEntryPoint();
    private void UseSelected(object? sender, RoutedEventArgs e) => _vm.UseSelected();
    private void UseInstruction(object? sender, TappedEventArgs e) => _vm.UseSelected();
    private async void Analyze(object? sender, RoutedEventArgs e) => await _vm.AnalyzeAsync();
    private async void FindCaves(object? sender, RoutedEventArgs e) => await _vm.FindCavesAsync();
    private void Cancel(object? sender, RoutedEventArgs e) => _vm.Cancel();
    private void DismissError(object? sender, RoutedEventArgs e) => _vm.DismissError();
    private async void JumpToAddress(object? sender, RoutedEventArgs e) => await _vm.JumpAsync();
    private async void JumpKeyDown(object? sender, KeyEventArgs e) { if (e.Key == Key.Enter) { e.Handled = true; await _vm.JumpAsync(); } }
    private async void NextPage(object? sender, RoutedEventArgs e)
    {
        if (_vm.Instructions.LastOrDefault() is { } last)
            await _vm.JumpAsync(last.Rva + (uint)last.Bytes.Split(' ', StringSplitOptions.RemoveEmptyEntries).Length);
    }
    private async void NavigateSection(object? sender, TappedEventArgs e)
    {
        if (this.FindControl<ListBox>("SectionList")?.SelectedItem is SectionRow section)
        { _vm.JumpAddress = section.Address; await _vm.JumpAsync(); _vm.CodeTab = 0; }
    }
    private async void NavigateReference(object? sender, TappedEventArgs e)
    {
        if (this.FindControl<ListBox>("ReferenceList")?.SelectedItem is ReferenceRow reference)
            await _vm.JumpAsync(reference.LocationRva);
    }
    private async void CopyInstruction(object? sender, RoutedEventArgs e)
    {
        if (_vm.SelectedInstruction is { } row && Clipboard is { } clipboard)
            await clipboard.SetTextAsync($"{row.Address}  {row.Bytes}  {row.Mnemonic} {row.Operands}");
    }
    private async void CopyHash(object? sender, RoutedEventArgs e)
    {
        if (_vm.HasDocument && Clipboard is { } clipboard)
            await clipboard.SetTextAsync(_vm.FullHash);
    }
    private async void OnShortcut(object? sender, KeyEventArgs e)
    {
        if (!e.KeyModifiers.HasFlag(KeyModifiers.Control)) return;
        if (e.Key == Key.O) { e.Handled = true; await PickFileAsync(); }
        else if (e.Key == Key.Enter) { e.Handled = true; await _vm.AnalyzeAsync(); }
        else if (e.Key == Key.S && e.KeyModifiers.HasFlag(KeyModifiers.Shift)) { e.Handled = true; await ExportAsync(); }
        else if (e.Key == Key.G) { e.Handled = true; _vm.Page = 0; this.FindControl<TextBox>("JumpBox")?.Focus(); }
    }
    private void OnDragOver(object? sender, DragEventArgs e) => e.DragEffects = !_vm.IsBusy && e.DataTransfer.Contains(DataFormat.File) ? DragDropEffects.Copy : DragDropEffects.None;
    private async void OnDrop(object? sender, DragEventArgs e)
    {
        if (_vm.IsBusy) return;
        var file = e.DataTransfer.TryGetFiles()?.FirstOrDefault()?.TryGetLocalPath();
        if (file is not null) await _vm.OpenAsync(file);
    }
    private sealed record Preferences(bool Dark);
}
