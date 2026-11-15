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
    private string _sectionName = ".hook";
    private CaveOption _selectedCave = CaveOption.Automatic;
    private bool _cavesScanned;
    private bool _updatingCaves;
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
    public string[] Methods { get; } = ["In-place · Method 3", "New section · Method 1", "Code cave · Method 2"];
    public int Method { get => _method; set { if (Set(ref _method, value)) { Raise(nameof(IsInPlace)); Raise(nameof(IsNewSection)); Raise(nameof(IsCodeCave)); Raise(nameof(MethodHint)); Raise(nameof(Warnings)); Raise(nameof(HasWarnings)); Invalidate(false); } } }
    public bool IsInPlace => Method == 0;
    public bool IsNewSection => Method == 1;
    public bool IsCodeCave => Method == 2;
    public string MethodHint => Method switch { 0 => "Absorb the insertion into existing padding.", 1 => "Hook → new section: restored instructions → payload → jump back.", _ => "Hook → code cave: restored instructions → payload → jump back." };
    public string SectionName { get => _sectionName; set { if (Set(ref _sectionName, value)) Invalidate(false); } }
    public CaveOption SelectedCave { get => _selectedCave; set { if (!_updatingCaves && value is not null && Set(ref _selectedCave, value)) Invalidate(false); } }
    public uint? SelectedCaveRva => _selectedCave.Placement?.Rva;
    public string CaveStatus => !_cavesScanned ? "Find candidates for this payload, or let analysis choose automatically." :
        CaveOptions.Count == 1 ? "No candidate fits the restored instructions, payload and return jump." : $"{CaveOptions.Count - 1:N0} candidates · zero/CC scan; review before use.";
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
    public bool HasWarnings => Warnings.Length > 0;
    public string Warnings => string.Join("\n", (_document?.Warnings ?? []).Where(w => !IsNewSection || !w.StartsWith("No MSVC Rich"))
        .Select(w => IsCodeCave && w.StartsWith("No MSVC Rich") ? "Toolchain unconfirmed. Review the discovered code caves before exporting." : w));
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
    public string SectionCount => _document is null ? "—" : _edit?.Method == InsertionMethod.NewSection ?
        $"{_document.Analyzer.Sections.Count} → {_document.Analyzer.Sections.Count + 1} sections" : $"{_document.Analyzer.Sections.Count} sections";
    public string ImageEntryDisplay => EntryPoint;
    public string CodeLocation => $"{_document?.Analyzer.GetSectionForRva(_viewRva)?.Name ?? ".text"}   /   RVA 0x{_viewRva:X8}";
    public string SelectedAddress => _selectedInstruction is null ? "Select an instruction" : $"RVA 0x{_selectedInstruction.Rva:X8}";
    public string Verdict => _edit is null ? "Ready to analyze" : _edit.Analysis.IsFeasible ? "Ready for export" : "Insertion blocked";
    public string VerdictDetail => _edit is null ? "Configure an insertion to see its impact." : _edit.Analysis.IsFeasible
        ? "Static checks passed. Review the plan before exporting." : string.Join(" ", _edit.Analysis.BlockingReasons);
    public string ZoneCount => _edit?.Analysis.ShiftZones.Count.ToString("N0") ?? "—";
    public string ReferenceCount => _edit?.References.Count.ToString("N0") ?? "—";
    public string AffectedSize => _edit is null ? "—" : FormatBytes(_edit.Analysis.AffectedRangeEnd - _edit.Analysis.InsertionRva);
    public string AvailablePadding => _edit is null ? "—" : $"{_edit.Analysis.AvailablePadding:N0} B";
    public string Metric1Label => IsInPlace ? "SHIFT ZONES" : IsNewSection ? "SECTION" : "CANDIDATES";
    public string Metric2Label => IsInPlace ? "REF. REPAIRS" : IsNewSection ? "PERMISSIONS" : "CAVE CAPACITY";
    public string Metric3Label => IsInPlace ? "AFFECTED CODE" : IsNewSection ? "RAW ALLOCATION" : "REQUIRED SPACE";
    public string Metric4Label => IsInPlace ? "PADDING FOUND" : IsNewSection ? "FILE GROWTH" : "REMAINING";
    public string Metric1 => _edit is null ? "—" : IsInPlace ? ZoneCount : IsNewSection ? _edit.Placement?.Section ?? "—" : _edit.CaveCandidates.Count.ToString("N0");
    public string Metric2 => _edit is null ? "—" : IsInPlace ? ReferenceCount : IsNewSection ? _edit.PlacementPermissions : $"{_edit.Placement?.Capacity:N0} B";
    public string Metric3 => _edit is null ? "—" : IsInPlace ? AffectedSize : IsNewSection ? $"{_edit.SectionRawSize:N0} B" : $"{_edit.Trampoline!.RequiredSpace:N0} B";
    public string Metric4 => _edit?.Output is null ? "—" : IsInPlace ? AvailablePadding : IsNewSection ?
        $"+{_edit.Output.Length - _edit.Document.Analyzer.RawData.Length:N0} B" : $"{_edit.Placement!.Capacity - _edit.Trampoline!.RequiredSpace:N0} B";
    public string ChangedBytes => _edit is null ? "—" : $"{_edit.ChangedBytes:N0}";
    public string AbsorptionSequence => _edit is null ? "Displacement will be visualized after analysis." :
        _edit.Method != InsertionMethod.InPlace ? $"Hook 0x{_edit.Trampoline!.Hook.Rva:X} → 0x{_edit.Trampoline.Rva:X} → 0x{_edit.Trampoline.Hook.ReturnRva:X}" :
        _edit.Zones.Count > 6 ? $"{_edit.Payload.Length:N0} → … → 0 bytes · {_edit.Zones.Count} zones" :
        string.Join("   →   ", _edit.Analysis.ShiftZones.Select(z => z.ShiftAmount.ToString()).Append("0")) + " bytes";
    public string PlanTitle => _edit?.MethodLabel ?? "Insertion plan";
    public string PlanHint => _edit?.Method == InsertionMethod.InPlace ? "Padding absorbs the shift. Code beyond the final zone stays in place." : "Restored instructions → payload → return after the overwritten span. PE entry point stays unchanged.";
    public bool HasDisplacement => _edit?.Method == InsertionMethod.InPlace;
    public bool HasPlacement => _edit?.Placement is not null;
    public string EmptyPlanHint => IsInPlace ? "Choose a location and payload to see displacement zones and reference repairs." :
        IsNewSection ? "Choose a hook location, section name and payload to preview the inline trampoline." : "Choose a hook location and payload, then find a code cave or use Automatic.";
    public string AnalysisCaption => _edit is null ? "No plan yet" : $"{_edit.Payload.Length:N0} payload bytes · {(IsInPlace ? "insertion" : "hook")} RVA 0x{_edit.Analysis.InsertionRva:X8}";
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
        $"{_edit.MethodLabel} · {_edit.Trampoline!.Hook.OverwriteSize} restored bytes + {_edit.Payload.Length} payload + 5 return jump";
    public string SummaryValidation => _edit?.Output is not null ? "PE structure and payload verified. Ready to export a separate copy." : VerdictDetail;
    public string SummaryHeading => IsInPlace ? "REFERENCE SUMMARY · TOP TYPES" : "PLACEMENT SUMMARY";
    public string SummaryReferences => _edit is null ? "No analysis yet." : HasPlacement ?
        $"Hook: 0x{_edit.Trampoline!.Hook.Rva:X8} · Return: 0x{_edit.Trampoline.Hook.ReturnRva:X8}\nTrampoline: {_edit.Placement!.Section} / 0x{_edit.Placement.Rva:X8} · Payload: 0x{_edit.Trampoline.PayloadRva:X8}\nDetached: {_edit.Trampoline.RequiredSpace:N0} B · Total footprint: {_edit.Trampoline.TotalFootprint:N0} B\n" +
        (IsNewSection ? $"Raw allocation: {Metric3} · File growth: {Metric4}" : $"Candidates: {Metric1} · Capacity: {Metric2} · Remaining: {Metric4}") :
        _edit.References.Count == 0 ? "No existing references need relocation." :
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
    public BatchObservableCollection<InstructionRow> TrampolineInstructions { get; } = [];
    public BatchObservableCollection<HexRow> HexRows { get; } = [];
    public BatchObservableCollection<SectionRow> Sections { get; } = [];
    public BatchObservableCollection<ZoneRow> Zones { get; } = [];
    public BatchObservableCollection<NarrativeStep> Steps { get; } = [];
    public BatchObservableCollection<ReferenceRow> References { get; } = [];
    public BatchObservableCollection<ChangeRow> Changes { get; } = [];
    public BatchObservableCollection<FactRow> PlacementFacts { get; } = [];
    public BatchObservableCollection<CaveOption> CaveOptions { get; } = [CaveOption.Automatic];
    public ObservableCollection<ActivityRow> Activities { get; } = [];

    public async Task OpenAsync(string path)
    {
        if (IsBusy) return;
        Error = ""; IsBusy = true; Status = "Reading PE headers and decoding the entry point…";
        try
        {
            var doc = await Task.Run(() => WorkbenchService.Open(path));
            _document = doc; Invalidate();
            SectionName = PlacementService.DefaultSectionName(doc);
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
            uint rva = WorkbenchService.ParseAddress(Address, AddressKind, _document);
            var document = _document; string kind = PayloadDescription;
            IsBusy = true; Status = "Analyzing insertion…"; _operation = new();
            var progress = new Progress<string>(message => Status = message);
            byte[] payload = IsAssembly ? (await PicAssembler.CompileForEditAsync(document, AssemblySource, (InsertionMethod)Method, rva, _operation.Token, SectionName, SelectedCaveRva)).Bytes :
                await Task.Run(() => WorkbenchService.CreatePayload(PayloadKind, NopCount, HexInput, BinaryPath));
            var edit = await Task.Run(() => IsInPlace ? WorkbenchService.Analyze(document, rva, payload, kind, progress, _operation.Token) :
                PlacementService.Prepare(document, (InsertionMethod)Method, payload, kind, progress, _operation.Token, SectionName, SelectedCaveRva, rva));
            _operation.Token.ThrowIfCancellationRequested();
            _edit = edit;
            if (IsCodeCave) PublishCaves(edit.CaveCandidates);
            var t = edit.Trampoline;
            Replace(PlacementFacts, edit.Placement is not { } p || t is null ? [] : new FactRow[] {
                new("Section / permissions", $"{p.Section} · {edit.PlacementPermissions}"),
                new("Hook RVA / overwritten", $"0x{t.Hook.Rva:X8} / 5 JMP + {t.Hook.OverwriteSize - 5} NOP = {t.Hook.OverwriteSize} B"),
                new("Trampoline RVA / file offset", $"0x{p.Rva:X8} / 0x{p.Offset:X8}"),
                new("Payload RVA / return RVA", $"0x{t.PayloadRva:X8} / 0x{t.Hook.ReturnRva:X8}"),
                new("Detached space", $"{t.Hook.OverwriteSize} restored + {payload.Length:N0} payload + 5 return JMP = {t.RequiredSpace:N0} B"),
                new("Total footprint", $"{t.Hook.OverwriteSize} hook + {t.RequiredSpace:N0} detached = {t.TotalFootprint:N0} B"),
                new(IsNewSection ? "Raw allocation / file growth" : "Capacity / remaining", IsNewSection ? $"{edit.SectionRawSize:N0} B / +{edit.Output!.Length - document.Analyzer.RawData.Length:N0} B" : $"{p.Capacity:N0} B / {p.Capacity - t.RequiredSpace:N0} B") });
            Replace(Zones, edit.Zones); Replace(Steps, edit.Steps); Replace(Changes, edit.Changes); FilterReferences();
            Replace(PreviewInstructions, edit.Output is null ? [] : WorkbenchService.Disassemble(document, edit.Analysis.InsertionRva, edit.Output, insertion: edit.Analysis.InsertionRva));
            Replace(TrampolineInstructions, edit.Trampoline is not { } block ? [] : WorkbenchService.Disassemble(document, block.Rva, edit.Output, insertion: block.PayloadRva));
            await DecodeAsync(rva); RefreshAnalysis(); Page = 1;
            Status = edit.Analysis.IsFeasible ? "Analysis complete · preview verified · nothing written yet" : "Insertion blocked · inspect the reasons in the analysis";
            AddActivity(edit.Analysis.IsFeasible ? "Insertion planned" : "Insertion blocked", IsInPlace ? $"{payload.Length:N0} bytes · {edit.Analysis.ShiftZones.Count} zones · {edit.References.Count:N0} repairs" :
                $"{edit.MethodLabel} · {edit.Placement!.Section} · RVA 0x{edit.Placement.Rva:X8} · {payload.Length:N0} bytes");
        }
        catch (OperationCanceledException) { Status = "Analysis cancelled. No file was written."; AddActivity("Analysis cancelled", "The original file is unchanged."); }
        catch (Exception ex) { Fail("Analysis could not complete", ex); }
        finally { IsBusy = false; _operation?.Dispose(); _operation = null; }
    }

    public void Cancel() { _operation?.Cancel(); Status = "Cancelling analysis…"; }

    public async Task FindCavesAsync()
    {
        if (!CanAnalyze || !IsCodeCave || _document is null) return;
        var document = _document; Invalidate(); Error = ""; IsBusy = true; _operation = new();
        Status = "Finding eligible code caves…";
        try
        {
            byte[] payload = IsAssembly ? await PicAssembler.AssembleAsync(document, AssemblySource, 0, _operation.Token) :
                await Task.Run(() => WorkbenchService.CreatePayload(PayloadKind, NopCount, HexInput, BinaryPath));
            uint hookRva = WorkbenchService.ParseAddress(Address, AddressKind, document);
            var candidates = await Task.Run(() => PlacementService.FindCaves(document, payload.Length, _operation.Token, hookRva));
            _operation.Token.ThrowIfCancellationRequested(); PublishCaves(candidates); Status = CaveStatus;
        }
        catch (OperationCanceledException) { Status = "Cave search cancelled."; }
        catch (Exception ex) { Fail("Could not find code caves", ex); }
        finally { IsBusy = false; _operation?.Dispose(); _operation = null; }
    }

    private void PublishCaves(IReadOnlyList<Placement> caves)
    {
        uint? selected = SelectedCaveRva;
        _updatingCaves = true;
        Replace(CaveOptions, new[] { CaveOption.Automatic }.Concat(caves.Select(c => new CaveOption(c))));
        _selectedCave = CaveOptions.FirstOrDefault(c => c.Placement?.Rva == selected) ?? CaveOption.Automatic;
        _cavesScanned = true; Raise(nameof(SelectedCave)); Raise(nameof(CaveStatus));
        _updatingCaves = false;
    }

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
    private void Invalidate(bool clearCaves = true)
    {
        _edit = null; Zones.Clear(); Steps.Clear(); References.Clear(); Changes.Clear(); PreviewInstructions.Clear(); TrampolineInstructions.Clear(); PlacementFacts.Clear();
        if (clearCaves)
        {
            _updatingCaves = true;
            _selectedCave = CaveOption.Automatic; _cavesScanned = false;
            Replace(CaveOptions, new[] { CaveOption.Automatic }); Raise(nameof(SelectedCave)); Raise(nameof(CaveStatus));
            _updatingCaves = false;
        }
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
            nameof(PlanTitle), nameof(PlanHint), nameof(HasDisplacement), nameof(HasPlacement), nameof(SummaryLocation), nameof(SummaryImpact), nameof(SummaryValidation), nameof(SummaryReferences), nameof(PayloadSummary),
            nameof(Metric1), nameof(Metric2), nameof(Metric3), nameof(Metric4), nameof(Metric1Label), nameof(Metric2Label), nameof(Metric3Label), nameof(Metric4Label),
            nameof(EmptyPlanHint), nameof(SummaryHeading), nameof(SectionCount), nameof(ImageEntryDisplay) }) Raise(property);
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
