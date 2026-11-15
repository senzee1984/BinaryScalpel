using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using AsmResolver.PE.File.Headers;
using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Models;
using BinaryScalpel.Models;
using Iced.Intel;
using Decoder = Iced.Intel.Decoder;

namespace BinaryScalpel.Desktop.Services;

public sealed record BinaryDocument(string Path, PeAnalyzer Analyzer, string Sha256, string Compiler, IReadOnlyList<string> Warnings)
{
    public string Name => System.IO.Path.GetFileName(Path);
    internal ImpactAnalyzer Engine { get; } = new(Analyzer);
    internal object AnalysisLock { get; } = new();
    internal IReadOnlyList<(uint Rva, int Size)>? PlacementPadding { get; set; }
}

public sealed record PreparedEdit(BinaryDocument Document, ImpactAnalysis Analysis, byte[] Payload,
    byte[]? Output, string Report, IReadOnlyList<NarrativeStep> Steps, IReadOnlyList<ZoneRow> Zones,
    IReadOnlyList<ReferenceRow> References, IReadOnlyList<ChangeRow> Changes, int ChangedBytes, string PayloadKind)
{
    public InsertionMethod Method { get; init; }
    public Placement? Placement { get; init; }
    public TrampolineInfo? Trampoline { get; init; }
    public string PlacementPermissions { get; init; } = "";
    public IReadOnlyList<Placement> CaveCandidates { get; init; } = [];
    public uint SectionRawSize { get; init; }
    public string MethodLabel => Method switch { InsertionMethod.NewSection => "New section", InsertionMethod.CodeCave => "Code cave", _ => "Segmented absorption" };
}

public static class WorkbenchService
{
    public static BinaryDocument Open(string path)
    {
        var analyzer = new PeAnalyzer(path);
        var warnings = new List<string>();
        if (!analyzer.Is64Bit || (ushort)analyzer.PeFile.FileHeader.Machine != 0x8664)
            warnings.Add("This image is not AMD64. Inspection is available; insertion is disabled.");
        if (analyzer.PeFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ClrDirectory).VirtualAddress != 0)
            warnings.Add("This is a managed image. Native .text insertion is outside the supported scope.");
        bool rich = analyzer.RawData.AsSpan(0, Math.Min(analyzer.RawData.Length, 4096)).IndexOf("Rich"u8) >= 0;
        if (!rich) warnings.Add("No MSVC Rich header was found. Other toolchains are outside the supported scope.");
        if (analyzer.Sections.Any(s => s.IsExecutable && s.IsWritable)) warnings.Add("An executable section is also writable. Check for packing or protection before editing.");
        return new(Path.GetFullPath(path), analyzer, Convert.ToHexString(SHA256.HashData(analyzer.RawData)),
            rich ? "MSVC · Rich header" : "Unconfirmed toolchain", warnings);
    }

    public static bool SupportsInsertion(BinaryDocument document) => document.Analyzer.Is64Bit &&
        (ushort)document.Analyzer.PeFile.FileHeader.Machine == 0x8664 &&
        document.Analyzer.PeFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ClrDirectory).VirtualAddress == 0;

    public static uint ParseAddress(string input, string kind, BinaryDocument document)
    {
        input = input.Trim().Replace("_", "");
        if (input.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) input = input[2..];
        if (!ulong.TryParse(input, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out ulong value))
            throw new ArgumentException("Enter a hexadecimal address, for example 0x12A0.");
        if (kind == "VA")
        {
            if (value < document.Analyzer.ImageBase) throw new ArgumentException("The VA is below the image base.");
            value -= document.Analyzer.ImageBase;
        }
        else if (kind == "File offset")
        {
            var section = document.Analyzer.Sections.FirstOrDefault(s => value >= s.RawOffset && value < (ulong)s.RawOffset + s.RawSize);
            if (section is null) throw new ArgumentException("That file offset is not backed by a section.");
            value = section.Rva + value - section.RawOffset;
        }
        if (value > uint.MaxValue) throw new ArgumentException("The address exceeds the RVA range.");
        return (uint)value;
    }

    public static byte[] CreatePayload(int kind, string nopCount, string hex, string binaryPath)
    {
        const int maxSize = 16 * 1024 * 1024;
        byte[] payload;
        if (kind == 0)
        {
            if (!int.TryParse(nopCount, out int n) || n <= 0 || n > maxSize)
                throw new ArgumentException("NOP count must be between 1 and 16,777,216 bytes.");
            payload = new byte[n]; Array.Fill(payload, (byte)0x90);
        }
        else if (kind == 1)
        {
            string cleaned = string.Concat(hex.Where(c => !char.IsWhiteSpace(c)));
            if (cleaned.Length == 0 || cleaned.Length % 2 != 0 || cleaned.Length > maxSize * 2)
                throw new ArgumentException("Hex input needs complete byte pairs, for example 90 90 90 90.");
            try { payload = Convert.FromHexString(cleaned); }
            catch (FormatException) { throw new ArgumentException("Hex input contains a character other than 0–9 or A–F."); }
        }
        else
        {
            if (string.IsNullOrWhiteSpace(binaryPath) || !File.Exists(binaryPath)) throw new ArgumentException("Select a binary payload file first.");
            var info = new FileInfo(binaryPath);
            if (info.Length is <= 0 or > maxSize) throw new ArgumentException("The binary payload must contain 1 to 16,777,216 bytes.");
            payload = File.ReadAllBytes(binaryPath);
        }
        return payload;
    }

    public static List<InstructionRow> Disassemble(BinaryDocument document, uint rva, byte[]? image = null, int count = 240, uint? insertion = null)
    {
        var analyzer = image is null ? document.Analyzer : new PeAnalyzer(image);
        byte[] data = image ?? analyzer.RawData;
        var off = analyzer.RvaToOffset(rva);
        if (off is null) throw new ArgumentException($"RVA 0x{rva:X} has no bytes in this file.");
        var section = analyzer.Sections.FirstOrDefault(s => rva >= s.Rva && rva < (long)s.Rva + Math.Max(s.VirtualSize, s.RawSize));
        int available = (int)Math.Min(data.Length - off.Value, section is null ? 4096 : (long)section.RawOffset + section.RawSize - off.Value);
        var decoder = Decoder.Create(analyzer.Is64Bit ? 64 : 32, new ByteArrayCodeReader(data, (int)off.Value, available));
        decoder.IP = rva;
        var formatter = new NasmFormatter();
        formatter.Options.HexPrefix = "0x"; formatter.Options.HexSuffix = "";
        formatter.Options.UppercaseHex = false; formatter.Options.SpaceAfterOperandSeparator = true;
        var writer = new TextOutput();
        var rows = new List<InstructionRow>();
        while (rows.Count < count && decoder.IP < (ulong)rva + (uint)available)
        {
            var ins = decoder.Decode();
            int local = (int)(ins.IP - rva);
            string bytes = Convert.ToHexString(data.AsSpan((int)off.Value + local, ins.Length));
            bytes = string.Join(' ', Enumerable.Range(0, bytes.Length / 2).Select(i => bytes.Substring(i * 2, 2)));
            writer.Builder.Clear(); formatter.Format(ins, writer);
            var split = writer.Builder.ToString().Split(' ', 2, StringSplitOptions.RemoveEmptyEntries);
            string note = insertion == (uint)ins.IP ? "INSERT HERE" : ins.IP == analyzer.GetEntryPointRva() ? "ENTRY POINT" :
                ins.IsInvalid ? "undecodable data" : ins.FlowControl is FlowControl.Call or FlowControl.IndirectCall ? "call" :
                ins.FlowControl == FlowControl.Return ? "return" : ins.IsIPRelativeMemoryOperand ? "RIP-relative" : "";
            rows.Add(new((uint)ins.IP, $"{ins.IP:X8}", bytes, split.ElementAtOrDefault(0) ?? "db", split.ElementAtOrDefault(1) ?? "", note, insertion == (uint)ins.IP));
            if (ins.Length == 0) break;
        }
        return rows;
    }

    public static List<HexRow> HexDump(BinaryDocument document, uint rva, byte[]? image = null)
    {
        byte[] data = image ?? document.Analyzer.RawData;
        var off = document.Analyzer.RvaToOffset(rva); if (off is null) return [];
        var rows = new List<HexRow>();
        for (int n = 0; n < Math.Min(1024, data.Length - off.Value); n += 16)
        {
            var bytes = data.Skip((int)off.Value + n).Take(16).ToArray();
            rows.Add(new($"{rva + n:X8}", string.Join(' ', bytes.Select(b => b.ToString("X2"))), new string(bytes.Select(b => b is >= 32 and <= 126 ? (char)b : '·').ToArray())));
        }
        return rows;
    }

    public static PreparedEdit Analyze(BinaryDocument document, uint rva, byte[] payload, string payloadKind,
        IProgress<string> progress, CancellationToken cancellation)
    {
        if (!SupportsInsertion(document)) throw new NotSupportedException("Editing is limited to native AMD64 images.");
        var engine = document.Engine;
        ImpactAnalysis analysis;
        lock (document.AnalysisLock)
            analysis = engine.Analyze(rva, payload.Length, cancellationToken: cancellation, progress: progress);
        var zones = new List<ZoneRow>();
        var steps = new List<NarrativeStep>();
        var refs = new List<ReferenceRow>();
        int consumed = 0;
        for (int i = 0; i < analysis.ShiftZones.Count; i++)
        {
            var z = analysis.ShiftZones[i]; consumed += z.AbsorbingPaddingSize;
            zones.Add(new($"{i + 1:00}", $"0x{z.StartRva:X8} – 0x{z.EndRva:X8}", $"+{z.ShiftAmount:N0} B", $"{z.AbsorbingPaddingSize:N0} B",
                $"{Math.Max(0, payload.Length - consumed):N0} B", $"Move {z.EndRva - z.StartRva:N0} bytes forward by {z.ShiftAmount:N0}. " +
                $"Consume {z.AbsorbingPaddingSize:N0} padding bytes at 0x{z.AbsorbingPaddingRva:X}; {Math.Max(0, payload.Length - consumed):N0} bytes remain to be absorbed.",
                100d * z.ShiftAmount / payload.Length, z.StartRva));
        }
        int Shift(uint address) => engine.GetShiftForRva(address, analysis.ShiftZones);
        var allRefs = AllReferences(analysis).ToList();
        foreach (var r in allRefs)
        {
            int targetShift = AddressMapping.IsExclusiveEnd(r.RefType) ? AddressMapping.EndShift(Shift, analysis.ShiftZones, r.TargetRva) : Shift(r.TargetRva);
            int delta = r.RefType is RefType.RipRelative or RefType.RelCall or RefType.RelJmp or RefType.RelJcc or RefType.RelShortJmp or RefType.RelShortJcc
                ? targetShift - Shift(r.LocationRva) : r.RefType is RefType.VolatileRangeSize or RefType.RelTableEntry ? targetShift - Shift(r.AuxRva) : targetShift;
            refs.Add(new(r.RefType.ToString(), $"0x{r.LocationRva:X8}", $"0x{r.TargetRva:X8}", $"0x{(long)r.TargetRva + targetShift:X8}",
                delta.ToString("+0;-0;0", CultureInfo.InvariantCulture), r.LocationRva));
        }
        steps.Add(new("01", "Locate the edit", $"Insert {payload.Length:N0} {payloadKind.ToLowerInvariant()} bytes at RVA 0x{rva:X8} " +
            $"(VA 0x{document.Analyzer.ImageBase + rva:X}, file offset 0x{document.Analyzer.RvaToOffset(rva):X}). The instruction-boundary check passed."));
        steps.Add(new("02", "Find room without adding a section", $"The scanner identified {analysis.AvailablePadding:N0} candidate padding bytes across {analysis.PaddingRegions.Count:N0} regions, " +
            $"including {analysis.TrailingPadding:N0} bytes of raw-section tail. Known jump tables and decoded instruction operands are excluded. Padding discovery remains heuristic."));
        steps.Add(new("03", "Absorb the displacement", analysis.ShiftZones.Count > 0
            ? $"{analysis.ShiftZones.Count:N0} zone(s) reduce the pending displacement from {payload.Length:N0} bytes to zero. " +
              $"The affected interval ends at 0x{analysis.AffectedRangeEnd:X8}. Zones are copied from last to first so unread bytes are not overwritten."
            : "There is not enough padding to construct a complete displacement plan. No output will be produced."));
        steps.Add(new("04", "Repair references once", $"{allRefs.Count:N0} references require repair. Relative displacements use Δ = target shift − instruction shift; " +
            $"VA/RVA fields follow their targets. {analysis.DuplicateClaimsSkipped:N0} overlapping collector claims and {analysis.CodeRefsInDataSkipped:N0} invalid/data-derived code references were excluded."));
        steps.Add(new("05", "Preserve the intended entry behavior", rva == document.Analyzer.GetEntryPointRva()
            ? "The PE entry point stays at the inserted bytes. Existing branches targeting this address follow the original instruction after it moves, so those branches bypass the new bytes."
            : $"The PE entry point follows its original instruction if it moves. {analysis.RefsToInsertionPoint.Count:N0} direct branch(es) to the insertion address follow the original instruction and bypass the new bytes."));
        bool cfg = analysis.CfgInfo is { } ci && (ci.Enabled || ci.Instrumented);
        steps.Add(new("06", "Check the output contract", cfg
            ? "CFG table entries are adjusted and CFG flags are cleared, matching the prototype. Content hashes change; existing Authenticode signatures are not renewed. Full C++ exception metadata is outside the supported scope."
            : "Content hashes change; existing Authenticode signatures are not renewed. Full C++ exception metadata is outside the supported scope. Runtime behavior still needs testing."));
        byte[]? output = null;
        var changes = new List<ChangeRow>(); int changed = 0;
        if (analysis.IsFeasible)
        {
            progress.Report("Building an in-memory preview and verifying repairs…");
            cancellation.ThrowIfCancellationRequested();
            output = new InPlaceInserter(document.Analyzer, _ => { }).Insert(rva, payload, analysis);
            Verify(document, analysis, payload, output);
            var original = document.Analyzer.RawData;
            for (int i = 0; i < original.Length;)
            {
                if (original[i] == output[i]) { i++; continue; }
                int start = i;
                while (i < original.Length && original[i] != output[i] && i - start < 16) { changed++; i++; }
                if (changes.Count < 2000) changes.Add(new($"0x{start:X8}", Convert.ToHexString(original.AsSpan(start, i - start)), Convert.ToHexString(output.AsSpan(start, i - start)), "Changed bytes"));
            }
            steps.Add(new("07", "Verify before writing", $"The candidate image reparses; file length, section count and section permissions are unchanged. " +
                $"All {allRefs.Count:N0} planned reference fields and the inserted payload match the expected bytes. {changed:N0} file bytes differ. The preview is only in memory until you export."));
        }
        else steps.Add(new("07", "Stop before modifying anything", string.Join(" ", analysis.BlockingReasons)));
        var report = new StringBuilder();
        report.AppendLine("BINARYSCALPEL · INSERTION REPORT").AppendLine(new string('─', 72))
            .AppendLine($"Desktop version: {BuildIdentity.Version}; engine module: {BuildIdentity.EngineId}")
            .AppendLine($"File: {document.Path}").AppendLine($"Source SHA-256: {document.Sha256}")
            .AppendLine($"Payload: {payloadKind}, {payload.Length:N0} bytes; SHA-256 {Convert.ToHexString(SHA256.HashData(payload))}")
            .AppendLine($"Verdict: {(analysis.IsFeasible ? "FEASIBLE WITHIN THE CURRENT MODEL" : "BLOCKED")}").AppendLine();
        foreach (var step in steps) report.AppendLine($"{step.Number}  {step.Title}").AppendLine(step.Detail).AppendLine();
        report.AppendLine("DISPLACEMENT ZONES");
        foreach (var zone in zones) report.AppendLine($"Zone {zone.Number} | {zone.Range} | shift {zone.Shift} | absorb {zone.Absorbed}").AppendLine(zone.Explanation);
        report.AppendLine().AppendLine("REFERENCE REPAIRS");
        foreach (var r in refs) report.AppendLine($"{r.Kind,-24} at {r.Location}  target {r.Target} → {r.NewTarget}  field delta {r.Delta}");
        report.AppendLine().AppendLine("LIMITS").AppendLine("Static structural checks are not a proof of semantic equivalence. Run functional regression tests on a separate output copy. Packed images, other compiler conventions and full MSVC C++ EH are not supported.");
        if (output is not null) report.AppendLine($"Output SHA-256: {Convert.ToHexString(SHA256.HashData(output))}");
        return new(document, analysis, (byte[])payload.Clone(), output, report.ToString(), steps, zones, refs, changes, changed, payloadKind);
    }

    public static IEnumerable<Reference> AllReferences(ImpactAnalysis a) => a.RelativeRefs.Concat(a.RipRelativeRefs)
        .Concat(a.AbsoluteRefs).Concat(a.MetadataRefs).Concat(a.CfgRefs).Concat(a.JumpTableRefs);

    public static void Verify(BinaryDocument document, ImpactAnalysis analysis, byte[] payload, byte[] output)
    {
        var original = document.Analyzer; var reparsed = new PeAnalyzer(output);
        if (output.Length != original.RawData.Length || reparsed.Sections.Count != original.Sections.Count)
            throw new InvalidOperationException("Output verification failed: the file length or section count changed.");
        foreach (var section in original.Sections)
        {
            var other = reparsed.GetSection(section.Name);
            if (other is null || section.Rva != other.Rva || section.RawOffset != other.RawOffset || section.RawSize != other.RawSize || section.Characteristics != other.Characteristics)
                throw new InvalidOperationException("Output verification failed: unexpected section-layout change.");
        }
        var offset = original.RvaToOffset(analysis.InsertionRva)!.Value;
        if (!output.AsSpan((int)offset, payload.Length).SequenceEqual(payload)) throw new InvalidOperationException("Inserted bytes failed verification.");
        var engine = new ImpactAnalyzer(original);
        int Shift(uint rva) => engine.GetShiftForRva(rva, analysis.ShiftZones);
        foreach (var r in AllReferences(analysis))
        {
            int t = AddressMapping.IsExclusiveEnd(r.RefType) ? AddressMapping.EndShift(Shift, analysis.ShiftZones, r.TargetRva) : Shift(r.TargetRva);
            bool relative = r.RefType is RefType.RelCall or RefType.RelJmp or RefType.RelJcc or RefType.RelShortJmp or RefType.RelShortJcc or RefType.RipRelative;
            int delta = relative ? t - Shift(r.LocationRva) : r.RefType is RefType.RelTableEntry or RefType.VolatileRangeSize ? t - Shift(r.AuxRva) : t;
            int old = checked((int)original.RvaToOffset(r.LocationRva)!.Value + r.RefOffset);
            int dest = old + Shift(r.LocationRva);
            long Read(byte[] data, int o) => r.RefSize == 1 ? (sbyte)data[o] : r.RefSize == 8 ? (long)BitConverter.ToUInt64(data, o)
                : relative || r.RefType == RefType.RelTableEntry ? BitConverter.ToInt32(data, o) : BitConverter.ToUInt32(data, o);
            if (Read(output, dest) != Read(original.RawData, old) + delta)
                throw new InvalidOperationException($"Reference verification failed at RVA 0x{r.LocationRva:X}: {r.RefType}.");
        }
    }

    public static async Task ExportAsync(PreparedEdit edit, string path, IProgress<string>? progress = null)
    {
        if (edit.Output is null || !edit.Analysis.IsFeasible) throw new InvalidOperationException("Analyze a feasible edit first.");
        path = Path.GetFullPath(path);
        if (string.Equals(path, edit.Document.Path, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("Choose a new filename; the original binary must be preserved.");
        progress?.Report("Verifying the source fingerprint…");
        await using (var source = new FileStream(edit.Document.Path, FileMode.Open, FileAccess.Read, FileShare.Read, 128 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            byte[] hash = await SHA256.HashDataAsync(source).ConfigureAwait(false);
            if (Convert.ToHexString(hash) != edit.Document.Sha256) throw new InvalidOperationException("The source file changed on disk. Reopen it and analyze again.");
        }
        string temporary = Path.Combine(Path.GetDirectoryName(path)!, $".binaryscalpel-{Guid.NewGuid():N}.tmp");
        try
        {
            progress?.Report("Writing the patched copy…");
            await File.WriteAllBytesAsync(temporary, edit.Output).ConfigureAwait(false);
            File.Move(temporary, path, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }

    private sealed class TextOutput : FormatterOutput
    {
        public StringBuilder Builder { get; } = new();
        public override void Write(string text, FormatterTextKind kind) => Builder.Append(text);
    }
}
