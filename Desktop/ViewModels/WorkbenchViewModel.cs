using System.Collections.ObjectModel;
using BinaryScalpel.Desktop.Models;
using BinaryScalpel.Desktop.Services;

namespace BinaryScalpel.Desktop.ViewModels;

public sealed class WorkbenchViewModel : Observable
{
    private BinaryDocument? _document;
    private PreparedEdit? _edit;
    private CancellationTokenSource? _operation;
    private bool _busy;
    private string _status = "Open a native PE to begin.";
    private string _error = "";
    private string _address = "";
    private string _addressKind = "RVA";
    private string _nopCount = "16";
    private string _hex = "90 90 90 90";
    private string _binPath = "";
    private string _jumpAddress = "";
    private string _referenceSearch = "";
    private int _payloadKind;
    private int _method;
    private string _assembly = "";
    private int _page;
    private int _codeTab;
    private uint _viewRva;
    private InstructionRow? _selectedInstruction;
    private bool _dark = true;

    public BinaryDocument? Document => _document;
    public string BuildLabel => $"Desktop preview {BuildIdentity.Version}";
    public string BuildDetails => BuildIdentity.Details;
    public string[] AddressKinds { get; } = ["RVA", "VA", "File offset"];
    public string[] PayloadKinds { get; } = ["NOP placeholder", "Hex bytes", "Binary file", "PIC assembly"];
    public string[] Methods { get; } = ["In-place · Method 3", "New section · Demo", "Code cave · Demo"];
    public int Method { get => _method; set { if (Set(ref _method, value)) { Raise(nameof(IsInPlace)); Raise(nameof(MethodHint)); Invalidate(); } } }
    public bool IsInPlace => Method == 0;
    public string MethodHint => Method == 0 ? "Absorb the insertion into existing padding." : "Entry point → payload → original entry. Restore state and fall through; no RET.";
    public string AssemblySource { get => _assembly; set { if (Set(ref _assembly, value)) Invalidate(); } }
    public PreparedEdit? Edit => _edit;
    public bool HasDocument => _document is not null;
    public bool IsEmpty => !HasDocument;
    public bool IsBusy { get => _busy; private set { Set(ref _busy, value); RefreshState(); } }
    public bool CanInteract => HasDocument && !IsBusy;
    public bool CanAnalyze => CanInteract && WorkbenchService.SupportsInsertion(_document!);
    public bool CanExport => CanInteract && _edit?.Output is not null;
    public bool HasAnalysis => _edit is not null;
    public bool NoAnalysis => !HasAnalysis;
    public bool HasPreview => _edit?.Output is not null;
    public bool NoPreview => !HasPreview;
    public bool HasError => !string.IsNullOrEmpty(_error);
    public bool HasWarnings => _document?.Warnings.Count > 0;
    public string Warnings => string.Join("\n", _document?.Warnings ?? []);
    public string Error { get => _error; private set { Set(ref _error, value); Raise(nameof(HasError)); } }
    public string Status { get => _status; private set => Set(ref _status, value); }
    public string Filename => _document?.Name ?? "No binary loaded";
    public string FilePath => _document?.Path ?? "Local, precise binary editing";
    public string Architecture => _document is null ? "—" : _document.Analyzer.Is64Bit ? "PE32+ / x64" : "PE32 / x86";
    public string ImageBase => _document is null ? "—" : $"0x{_document.Analyzer.ImageBase:X}";
    public string EntryPoint => _document is null ? "—" : $"0x{_document.Analyzer.GetEntryPointRva():X8}";
    public string FileSize => _document is null ? "—" : FormatBytes(_document.Analyzer.RawData.Length);
    public string Compiler => _document?.Compiler ?? "MSVC x64 · native PE";
    public string ShortHash => _document is null ? "" : $"SHA-256  {_document.Sha256[..16].ToLowerInvariant()}…";
    public string FullHash => _document?.Sha256 ?? "";
    public string SectionCount => _document is null ? "—" : $"{_document.Analyzer.Sections.Count} sections";
    public string CodeLocation => $"{_document?.Analyzer.GetSectionForRva(_viewRva)?.Name ?? ".text"}   /   RVA 0x{_viewRva:X8}";
    public string SelectedAddress => _selectedInstruction is null ? "Select an instruction" : $"RVA 0x{_selectedInstruction.Rva:X8}";
    public string Verdict => _edit is null ? "Ready to analyze" : _edit.Analysis.IsFeasible ? "Ready for export" : "Insertion blocked";
    public string VerdictDetail => _edit is null ? "Configure an insertion to see its impact." : _edit.Analysis.IsFeasible
        ? "Static checks passed. Review the plan before exporting." : string.Join(" ", _edit.Analysis.BlockingReasons);
    public string ZoneCount => _edit?.Analysis.ShiftZones.Count.ToString("N0") ?? "—";
    public string ReferenceCount => _edit?.References.Count.ToString("N0") ?? "—";
    public string AffectedSize => _edit is null ? "—" : FormatBytes(_edit.Analysis.AffectedRangeEnd - _edit.Analysis.InsertionRva);
    public string AvailablePadding => _edit is null ? "—" : $"{_edit.Analysis.AvailablePadding:N0} B";
    public string ChangedBytes => _edit is null ? "—" : $"{_edit.ChangedBytes:N0}";
    public string AbsorptionSequence => _edit is null ? "Displacement will be visualized after analysis." :
        _edit.Method != InsertionMethod.InPlace ? $"Entry → 0x{_edit.Analysis.InsertionRva:X} → original entry" :
        _edit.Zones.Count > 6 ? $"{_edit.Payload.Length:N0} → … → 0 bytes · {_edit.Zones.Count} zones" :
        string.Join("   →   ", _edit.Analysis.ShiftZones.Select(z => z.ShiftAmount.ToString()).Append("0")) + " bytes";
    public string PlanTitle => _edit?.MethodLabel ?? "Insertion plan";
    public string PlanHint => _edit?.Method == InsertionMethod.InPlace ? "Padding absorbs the shift. Code beyond the final zone stays in place." : "Original code stays in place. A direct jump resumes at the original entry point.";
    public bool HasDisplacement => _edit?.Method == InsertionMethod.InPlace;
    public string AnalysisCaption => _edit is null ? "No plan yet" : $"{_edit.Payload.Length:N0} bytes at RVA 0x{_edit.Analysis.InsertionRva:X8}";
    public string ChangeCaption => _edit is null ? "" : $"{_edit.ChangedBytes:N0} changed bytes · first {_edit.Changes.Count:N0} changed runs shown";
    public string Report => _edit?.Report ?? "Analyze an insertion to generate a detailed report.";
    public string PayloadDescription => PayloadKind switch { 0 => "NOP placeholder", 1 => "Hex bytes", 2 => "Binary file", _ => "PIC assembly" };
    public string PayloadSummary
    {
        get
        {
            if (IsAssembly) return _edit is not null ? $"{_edit.Payload.Length:N0} bytes · PIC assembly" : "Assembled locally when you analyze";
            try { var bytes = WorkbenchService.CreatePayload(PayloadKind, NopCount, HexInput, BinaryPath); return $"{bytes.Length:N0} bytes · {PayloadDescription}"; }
            catch { return "Enter valid payload bytes"; }
        }
    }
    public string BinaryFilename => string.IsNullOrWhiteSpace(_binPath) ? "No file selected" : Path.GetFileName(_binPath);
    public string Address { get => _address; set { if (Set(ref _address, value)) Invalidate(); } }
    public string AddressKind { get => _addressKind; set { if (Set(ref _addressKind, value)) Invalidate(); } }
    public string NopCount { get => _nopCount; set { if (Set(ref _nopCount, value)) Invalidate(); } }
    public string HexInput { get => _hex; set { if (Set(ref _hex, value)) Invalidate(); } }
    public string BinaryPath { get => _binPath; set { if (Set(ref _binPath, value)) { Raise(nameof(BinaryFilename)); Invalidate(); } } }
    public int PayloadKind { get => _payloadKind; set { if (Set(ref _payloadKind, value)) { Raise(nameof(IsNop)); Raise(nameof(IsHex)); Raise(nameof(IsBin)); Raise(nameof(IsAssembly)); Raise(nameof(PayloadDescription)); Invalidate(); } } }
    public bool IsNop => PayloadKind == 0;
    public bool IsHex => PayloadKind == 1;
    public bool IsBin => PayloadKind == 2;
    public bool IsAssembly => PayloadKind == 3;
    public string SummaryLocation => _edit is null ? "—" : $"RVA 0x{_edit.Analysis.InsertionRva:X8} · {_edit.Payload.Length:N0} payload bytes";
    public string SummaryImpact => _edit is null ? "—" : _edit.Method == InsertionMethod.InPlace ?
        $"{_edit.Zones.Count:N0} displacement zones · {_edit.References.Count:N0} repaired references" :
        $"{_edit.MethodLabel} · original instructions stay in place";
    public string SummaryValidation => _edit?.Output is not null ? "PE structure and payload verified. Ready to export a separate copy." : VerdictDetail;
    public string SummaryReferences => _edit is null ? "No analysis yet." : _edit.References.Count == 0 ? "No existing references need relocation." :
        string.Join("\n", _edit.References.GroupBy(r => r.Kind).OrderByDescending(g => g.Count()).Take(5).Select(g => $"{g.Key}    {g.Count():N0}"));
    public int Page { get => _page; set { Set(ref _page, value); Raise(nameof(IsWorkspace)); Raise(nameof(IsPlan)); Raise(nameof(IsReport)); } }
    public bool IsWorkspace => Page == 0;
    public bool IsPlan => Page == 1;
    public bool IsReport => Page == 2;
    public int CodeTab { get => _codeTab; set => Set(ref _codeTab, value); }
    public bool IsDark { get => _dark; set { Set(ref _dark, value); Raise(nameof(ThemeLabel)); } }
    public string ThemeLabel => IsDark ? "☼   Daylight" : "☾   Midnight";
    public string JumpAddress { get => _jumpAddress; set => Set(ref _jumpAddress, value); }
    public string ReferenceSearch { get => _referenceSearch; set { Set(ref _referenceSearch, value); FilterReferences(); } }
    public InstructionRow? SelectedInstruction { get => _selectedInstruction; set { Set(ref _selectedInstruction, value); Raise(nameof(SelectedAddress)); } }
    public BatchObservableCollection<InstructionRow> Instructions { get; } = [];
    public BatchObservableCollection<InstructionRow> PreviewInstructions { get; } = [];
    public BatchObservableCollection<HexRow> HexRows { get; } = [];
    public BatchObservableCollection<SectionRow> Sections { get; } = [];
    public BatchObservableCollection<ZoneRow> Zones { get; } = [];
    public BatchObservableCollection<NarrativeStep> Steps { get; } = [];
    public BatchObservableCollection<ReferenceRow> References { get; } = [];
    public BatchObservableCollection<ChangeRow> Changes { get; } = [];
    public ObservableCollection<ActivityRow> Activities { get; } = [];

    public async Task OpenAsync(string path)
    {
        if (IsBusy) return;
        Error = ""; IsBusy = true; Status = "Reading PE headers and decoding the entry point…";
        try
        {
            var doc = await Task.Run(() => WorkbenchService.Open(path));
            _document = doc; Invalidate();
            AddressKind = "RVA"; Address = $"0x{doc.Analyzer.GetEntryPointRva():X8}";
            JumpAddress = Address;
            Replace(Sections, doc.Analyzer.Sections.Select(s => new SectionRow(s.Name, $"0x{s.Rva:X8}",
                $"{s.VirtualSize:N0} B", $"{s.RawSize:N0} B", $"{(s.IsReadable ? "R" : "–")}{(s.IsWritable ? "W" : "–")}{(s.IsExecutable ? "X" : "–")}")));
            await DecodeAsync(doc.Analyzer.GetEntryPointRva());
            Page = 0; CodeTab = 0; RaiseDocument();
            Status = $"{doc.Name} loaded · original file preserved";
            AddActivity("Binary opened", $"{FileSize} · {Architecture} · {Compiler}");
        }
        catch (Exception ex) { Fail("Could not open the binary", ex); }
        finally { IsBusy = false; }
    }

    public async Task JumpAsync(uint? rva = null)
    {
        if (_document is null || IsBusy) return;
        try
        {
            uint target = rva ?? WorkbenchService.ParseAddress(JumpAddress, "RVA", _document);
            IsBusy = true; await DecodeAsync(target); Error = ""; Page = 0;
        }
        catch (Exception ex) { Fail("Could not navigate", ex); }
        finally { IsBusy = false; }
    }

    private async Task DecodeAsync(uint rva)
    {
        var doc = _document!;
        var rows = await Task.Run(() => WorkbenchService.Disassemble(doc, rva, insertion: TryInsertion()));
        Replace(Instructions, rows); Replace(HexRows, WorkbenchService.HexDump(doc, rva));
        _viewRva = rva; JumpAddress = $"0x{rva:X8}"; Raise(nameof(CodeLocation));
        SelectedInstruction = rows.FirstOrDefault();
    }

    public void UseEntryPoint()
    {
        if (_document is null || IsBusy) return;
        AddressKind = "RVA"; Address = EntryPoint;
    }

    public void UseSelected()
    {
        if (SelectedInstruction is null || IsBusy) return;
        AddressKind = "RVA"; Address = $"0x{SelectedInstruction.Rva:X8}";
        Status = $"Insertion point set to {Address}.";
    }

    public async Task AnalyzeAsync()
    {
        if (!CanAnalyze || _document is null) return;
        Error = ""; _edit = null; RefreshAnalysis();
        try
        {
            uint rva = IsInPlace ? WorkbenchService.ParseAddress(Address, AddressKind, _document) : _document.Analyzer.GetEntryPointRva();
            var document = _document; string kind = PayloadDescription;
            IsBusy = true; Status = "Analyzing insertion…"; _operation = new();
            var progress = new Progress<string>(message => Status = message);
            byte[] payload = IsAssembly ? (await PicAssembler.CompileForEditAsync(document, AssemblySource, (InsertionMethod)Method, rva, _operation.Token)).Bytes :
                await Task.Run(() => WorkbenchService.CreatePayload(PayloadKind, NopCount, HexInput, BinaryPath));
            var edit = await Task.Run(() => IsInPlace ? WorkbenchService.Analyze(document, rva, payload, kind, progress, _operation.Token) :
                PlacementService.Prepare(document, (InsertionMethod)Method, payload, kind, progress, _operation.Token));
            _operation.Token.ThrowIfCancellationRequested();
            _edit = edit;
            Replace(Zones, edit.Zones); Replace(Steps, edit.Steps); Replace(Changes, edit.Changes); FilterReferences();
            Replace(PreviewInstructions, edit.Output is null ? [] : WorkbenchService.Disassemble(document, edit.Analysis.InsertionRva, edit.Output, insertion: edit.Analysis.InsertionRva));
            await DecodeAsync(rva); RefreshAnalysis(); Page = 1;
            Status = edit.Analysis.IsFeasible ? "Analysis complete · preview verified · nothing written yet" : "Insertion blocked · inspect the reasons in the analysis";
            AddActivity(edit.Analysis.IsFeasible ? "Insertion planned" : "Insertion blocked", $"{payload.Length:N0} bytes · {edit.Analysis.ShiftZones.Count} zones · {edit.References.Count:N0} repairs");
        }
        catch (OperationCanceledException) { Status = "Analysis cancelled. No file was written."; AddActivity("Analysis cancelled", "The original file is unchanged."); }
        catch (Exception ex) { Fail("Analysis could not complete", ex); }
        finally { IsBusy = false; _operation?.Dispose(); _operation = null; }
    }

    public void Cancel() { _operation?.Cancel(); Status = "Cancelling analysis…"; }

    public async Task ExportAsync(string path)
    {
        if (!CanExport || _edit is null) return;
        IsBusy = true; Error = "";
        try
        {
            await WorkbenchService.ExportAsync(_edit, path, new Progress<string>(message => Status = message));
            Status = $"Exported {Path.GetFileName(path)} · original preserved";
            AddActivity("Patched copy exported", path);
        }
        catch (Exception ex) { Fail("Export failed", ex); }
        finally { IsBusy = false; }
    }

    public void ReportSaved(string path) { Status = "Analysis report saved."; AddActivity("Report saved", path); }
    public void ShowError(string message) { Error = message; Status = message; }
    public void DismissError() => Error = "";

    private void Fail(string title, Exception ex)
    {
        Error = $"{title}: {ex.Message}"; Status = title; AddActivity(title, ex.Message);
    }
    private void AddActivity(string title, string detail)
    {
        Activities.Insert(0, new(DateTime.Now.ToString("HH:mm:ss"), title, detail));
        if (Activities.Count > 100) Activities.RemoveAt(Activities.Count - 1);
    }
    private uint? TryInsertion()
    {
        try { return _document is null ? null : WorkbenchService.ParseAddress(Address, AddressKind, _document); } catch { return null; }
    }
    private void Invalidate()
    {
        _edit = null; Zones.Clear(); Steps.Clear(); References.Clear(); Changes.Clear(); PreviewInstructions.Clear();
        RefreshAnalysis(); Raise(nameof(PayloadSummary));
        if (HasDocument && !IsBusy) Status = "Edit changed · analyze to refresh the preview";
    }
    private void FilterReferences()
    {
        string search = _referenceSearch.Trim();
        Replace(References, (_edit?.References ?? []).Where(r => search.Length == 0 ||
            $"{r.Kind} {r.Location} {r.Target}".Contains(search, StringComparison.OrdinalIgnoreCase)));
    }
    private void RefreshState()
    {
        foreach (string property in new[] { nameof(CanInteract), nameof(CanAnalyze), nameof(CanExport), nameof(HasAnalysis), nameof(NoAnalysis), nameof(HasPreview), nameof(NoPreview) }) Raise(property);
    }
    private void RefreshAnalysis()
    {
        foreach (string property in new[] { nameof(Verdict), nameof(VerdictDetail), nameof(ZoneCount), nameof(ReferenceCount), nameof(AffectedSize), nameof(AvailablePadding),
            nameof(ChangedBytes), nameof(AbsorptionSequence), nameof(AnalysisCaption), nameof(ChangeCaption), nameof(Report), nameof(HasAnalysis), nameof(NoAnalysis), nameof(HasPreview), nameof(NoPreview), nameof(CanExport),
            nameof(PlanTitle), nameof(PlanHint), nameof(HasDisplacement), nameof(SummaryLocation), nameof(SummaryImpact), nameof(SummaryValidation), nameof(SummaryReferences), nameof(PayloadSummary) }) Raise(property);
    }
    private void RaiseDocument()
    {
        foreach (string property in new[] { nameof(HasDocument), nameof(IsEmpty), nameof(Filename), nameof(FilePath), nameof(Architecture), nameof(ImageBase), nameof(EntryPoint),
            nameof(FileSize), nameof(Compiler), nameof(ShortHash), nameof(FullHash), nameof(SectionCount), nameof(HasWarnings), nameof(Warnings) }) Raise(property);
        RefreshAnalysis(); RefreshState();
    }
    private static string FormatBytes(long bytes) => bytes >= 1024 * 1024 ? $"{bytes / (1024d * 1024):0.00} MB" : bytes >= 1024 ? $"{bytes / 1024d:0.0} KB" : $"{bytes:N0} B";
    private static void Replace<T>(BatchObservableCollection<T> target, IEnumerable<T> items) => target.ReplaceAll(items);
}
