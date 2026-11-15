using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Models;
using BinaryScalpel.Models;

namespace BinaryScalpel.Desktop.Services;

public enum InsertionMethod { InPlace, NewSection, CodeCave }
public sealed record Placement(uint Rva, uint Offset, int Capacity, string Section)
{
    public string Label => $"{Section} · 0x{Rva:X8} · {Capacity:N0} B";
}

/// <summary>Methods 1 and 2. Existing instructions are never relocated.</summary>
public static class PlacementService
{
    private static void ValidateImage(BinaryDocument document)
    {
        if (!WorkbenchService.SupportsInsertion(document)) throw new NotSupportedException("Editing requires a native AMD64 image.");
        var pe = document.Analyzer;
        if (((ushort)pe.PeFile.FileHeader.Characteristics & 0x2000) != 0 || pe.IsGuiApplication() == false && pe.GetSubsystemName() != "Windows Console")
            throw new NotSupportedException("The auxiliary methods support native Windows EXEs only.");
        uint ep = pe.GetEntryPointRva();
        if (ep == 0 || pe.GetSectionForRva(ep)?.IsExecutable != true)
            throw new InvalidOperationException("Methods 1 and 2 require an executable original entry point.");
    }

    public static string DefaultSectionName(BinaryDocument document) =>
        Enumerable.Range(0, 100).Select(i => i == 0 ? ".bsc" : $".bsc{i}").First(n => document.Analyzer.GetSection(n) is null);

    public static Placement Locate(BinaryDocument document, InsertionMethod method, int payloadSize, CancellationToken token,
        string? sectionName = null, uint? caveRva = null)
    {
        token.ThrowIfCancellationRequested(); ValidateImage(document);
        var pe = document.Analyzer;
        int needed = checked(payloadSize + 5); // rel32 jump back to the original entry point
        if (method == InsertionMethod.NewSection)
        {
            var header = pe.PeFile.OptionalHeader;
            if (header.SectionAlignment < 4096 || header.FileAlignment < 512 || header.FileAlignment > 65536)
                throw new InvalidOperationException("This image has an unsupported section alignment.");
            uint end = pe.Sections.Max(s => checked(s.Rva + Math.Max(s.VirtualSize, s.RawSize)));
            uint rva = Align(Math.Max(end, header.SizeOfImage), header.SectionAlignment);
            string name = sectionName ?? DefaultSectionName(document);
            if (name.Length is < 1 or > 8 || name.Any(c => c < '!' || c > '~' || c == '/'))
                throw new InvalidOperationException("Section name must contain 1–8 printable ASCII characters, without spaces or '/'.");
            if (pe.GetSection(name) is not null) throw new InvalidOperationException($"Section '{name}' already exists. Choose another name.");
            return new(rva, Align(checked((uint)pe.RawData.Length), header.FileAlignment), needed, name);
        }
        if (method != InsertionMethod.CodeCave) throw new ArgumentException("Choose a placement method.");
        return ChooseCave(FindCaves(document, payloadSize, token), needed, caveRva);
    }

    private static Placement ChooseCave(IReadOnlyList<Placement> caves, int needed, uint? rva) =>
        (rva is null ? caves.FirstOrDefault() : caves.FirstOrDefault(c => c.Rva == rva)) ??
        throw new InvalidOperationException(rva is null
            ? $"No eligible executable cave can hold {needed:N0} bytes (payload + 5-byte return jump). Try New section or a smaller payload."
            : $"The selected cave at 0x{rva:X8} is not eligible for {needed:N0} bytes. Find candidates again or choose Automatic.");

    public static IReadOnlyList<Placement> FindCaves(BinaryDocument document, int payloadSize, CancellationToken token)
    {
        token.ThrowIfCancellationRequested(); ValidateImage(document);
        var pe = document.Analyzer;
        uint ep = pe.GetEntryPointRva(); int needed = checked(payloadSize + 5);
        // Use the instruction-aware scanner, never the raw run-of-zero heuristic.
        ImpactAnalysis scan;
        lock (document.AnalysisLock) scan = document.Engine.Analyze(ep, 1, cancellationToken: token);
        var text = pe.GetTextSection()!;
        var functions = pe.GetFunctionRanges();
        var candidates = new List<(uint Rva, int Size)>();
        foreach (var region in scan.PaddingRegions.OrderBy(p => p.Rva))
        {
            if (candidates.Count > 0 && (ulong)candidates[^1].Rva + (uint)candidates[^1].Size == region.Rva)
                candidates[^1] = (candidates[^1].Rva, checked(candidates[^1].Size + region.Size));
            else candidates.Add(region);
        }
        // Exclude occupied ranges from the entire advertised capacity, not only the requested prefix.
        var excluded = functions.Select(f => ((ulong)f.StartRva, (ulong)f.EndRva))
            .Concat(pe.PeFile.OptionalHeader.DataDirectories.Where((d, i) => i != 4 && d.VirtualAddress != 0 && d.Size != 0)
                .Select(d => ((ulong)d.VirtualAddress, (ulong)d.VirtualAddress + d.Size)))
            .Append(((ulong)ep, (ulong)ep + 1)).OrderBy(r => r.Item1).ToList();
        ulong limit = Math.Min((ulong)text.Rva + text.RawSize, pe.PeFile.OptionalHeader.SizeOfImage);
        foreach (var other in pe.Sections.Where(s => s.Rva > text.Rva)) limit = Math.Min(limit, other.Rva);
        var result = new List<Placement>();
        foreach (var region in candidates)
        {
            token.ThrowIfCancellationRequested();
            ulong cursor = region.Rva, end = Math.Min((ulong)region.Rva + (uint)region.Size, limit);
            foreach (var (start, stop) in excluded)
            {
                if (stop <= cursor) continue;
                if (start >= end) break;
                AddRuns(cursor, Math.Min(start, end)); cursor = Math.Max(cursor, stop);
                if (cursor >= end) break;
            }
            AddRuns(cursor, end);
        }
        return result.OrderByDescending(c => c.Capacity).ThenBy(c => c.Rva).ToArray();

        void AddRuns(ulong start, ulong end)
        {
            if (end <= start || end - start < (uint)needed) return;
            uint? offset = pe.RvaToOffset((uint)start);
            if (offset is null) return;
            int length = checked((int)Math.Min(end - start, (ulong)pe.RawData.Length - offset.Value));
            int run = -1;
            for (int i = 0; i <= length; i++)
            {
                if ((i & 0xFFF) == 0) token.ThrowIfCancellationRequested();
                if (i < length && pe.RawData[(int)offset.Value + i] is 0 or 0xCC) { if (run < 0) run = i; }
                else if (run >= 0)
                {
                    if (i - run >= needed) result.Add(new(checked((uint)start + (uint)run), offset.Value + (uint)run, i - run, text.Name));
                    run = -1;
                }
            }
        }
    }

    public static PreparedEdit Prepare(BinaryDocument document, InsertionMethod method, byte[] payload, string kind,
        IProgress<string> progress, CancellationToken token, string? sectionName = null, uint? caveRva = null)
    {
        if (payload.Length is <= 0 or > 16 * 1024 * 1024) throw new ArgumentException("Payload size is out of range.");
        progress.Report("Finding payload placement…");
        var caves = method == InsertionMethod.CodeCave ? FindCaves(document, payload.Length, token) : [];
        var location = method == InsertionMethod.CodeCave ? ChooseCave(caves, payload.Length + 5, caveRva) :
            Locate(document, method, payload.Length, token, sectionName);
        var pe = document.Analyzer; byte[] original = pe.RawData;
        int nt = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(original.AsSpan(0x3c)));
        int opt = nt + 24;
        int table = opt + BinaryPrimitives.ReadUInt16LittleEndian(original.AsSpan(nt + 20));
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(original.AsSpan(nt + 6));
        int size = checked(payload.Length + 5);
        byte[] output;
        void Write32(int offset, uint value) => BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(offset), value);
        if (method == InsertionMethod.NewSection)
        {
            int next = checked(table + count * 40);
            uint firstRaw = pe.Sections.Where(s => s.RawSize > 0).Min(s => s.RawOffset);
            if (count >= 96 || next + 40 > Math.Min(firstRaw, pe.PeFile.OptionalHeader.SizeOfHeaders) ||
                original.AsSpan(next, 40).IndexOfAnyExcept((byte)0) >= 0)
                throw new InvalidOperationException("There is no unused section-header slot. Header expansion is not supported; use another method.");
            uint rawSize = Align((uint)size, pe.PeFile.OptionalHeader.FileAlignment);
            output = new byte[checked((int)(location.Offset + rawSize))];
            original.CopyTo(output, 0); // Overlay/certificate bytes retain their offsets.
            Encoding.ASCII.GetBytes(location.Section).CopyTo(output, next);
            Write32(next + 8, (uint)size); Write32(next + 12, location.Rva);
            Write32(next + 16, rawSize); Write32(next + 20, location.Offset);
            Write32(next + 36, 0x60000020); // initialized executable code, read/execute
            BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(nt + 6), checked((ushort)(count + 1)));
            Write32(opt + 4, checked(BinaryPrimitives.ReadUInt32LittleEndian(original.AsSpan(opt + 4)) + rawSize));
            Write32(opt + 56, Align(checked(location.Rva + (uint)size), pe.PeFile.OptionalHeader.SectionAlignment));
        }
        else
        {
            output = (byte[])original.Clone();
            for (int i = 0; i < count; i++)
            {
                int h = table + i * 40;
                uint start = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(h + 12));
                if (start == pe.GetSection(location.Section)!.Rva)
                    Write32(h + 8, Math.Max(BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(h + 8)), checked(location.Rva - start + (uint)size)));
            }
        }
        token.ThrowIfCancellationRequested();
        payload.CopyTo(output, checked((int)location.Offset));
        int jump = checked((int)location.Offset + payload.Length);
        output[jump] = 0xE9;
        int delta = checked((int)((long)pe.GetEntryPointRva() - ((long)location.Rva + size)));
        BinaryPrimitives.WriteInt32LittleEndian(output.AsSpan(jump + 1), delta);
        Write32(opt + 16, location.Rva); Write32(opt + 64, 0); // invalidated checksum
        var reparsed = new PeAnalyzer(output);
        if (reparsed.GetEntryPointRva() != location.Rva || reparsed.RvaToOffset(location.Rva) != location.Offset ||
            reparsed.GetSectionForRva(location.Rva)?.IsExecutable != true ||
            reparsed.Sections.Count != pe.Sections.Count + (method == InsertionMethod.NewSection ? 1 : 0) ||
            !output.AsSpan((int)location.Offset, payload.Length).SequenceEqual(payload))
            throw new InvalidOperationException("Placement verification failed.");
        foreach (var s in pe.Sections)
        {
            var after = reparsed.GetSection(s.Name)!;
            if (s.Rva != after.Rva || s.RawOffset != after.RawOffset || s.RawSize != after.RawSize || s.Characteristics != after.Characteristics)
                throw new InvalidOperationException("An existing section moved or changed permissions.");
        }
        var changes = new List<ChangeRow>(); int changed = 0;
        for (int i = 0; i < output.Length;)
        {
            if (i < original.Length && original[i] == output[i]) { i++; continue; }
            int start = i;
            while (i < output.Length && (i >= original.Length || original[i] != output[i]) && i - start < 16) { changed++; i++; }
            if (changes.Count < 2000) changes.Add(new($"0x{start:X8}", start >= original.Length ? "—" : Convert.ToHexString(original.AsSpan(start, Math.Min(i, original.Length) - start)), Convert.ToHexString(output.AsSpan(start, i - start)), start >= original.Length ? "Added bytes" : "Changed bytes"));
        }
        string label = method == InsertionMethod.NewSection ? "New section" : "Code cave";
        NarrativeStep[] steps = [new("01", "Place the payload", $"{payload.Length:N0} bytes at RVA 0x{location.Rva:X8} in {location.Section}. " + (method == InsertionMethod.NewSection ? "A read/execute section is appended." : "Existing executable padding is reused; cave discovery remains heuristic.")),
            new("02", "Continue at the original entry", $"Entry point → payload → direct jump to 0x{pe.GetEntryPointRva():X8}. The payload must restore its state and fall through; do not end it with RET."),
            new("03", "Verify the candidate", "Payload, entry point and section layout checked. Existing code does not move. Changes remain in memory until export."),
            new("04", "Runtime scope", "Startup insertion for native EXEs. TLS callbacks run before the entry point. Signatures are not renewed; payload unwinding and arbitrary interior hooks are not supported.")];
        var analysis = new ImpactAnalysis { InsertionRva = location.Rva, InsertionSize = payload.Length, AffectedRangeStart = location.Rva,
            AffectedRangeEnd = checked(location.Rva + (uint)size), AvailablePadding = method == InsertionMethod.CodeCave ? location.Capacity : 0 };
        string placementReport = $"Method: {(method == InsertionMethod.NewSection ? 1 : 2)}\nSection: {location.Section}\nPayload RVA: 0x{location.Rva:X8}\nFile offset: 0x{location.Offset:X8}\nRequired space: {size:N0} bytes (payload + return jump)\n" +
            $"Original entry point: 0x{pe.GetEntryPointRva():X8}\nNew entry point: 0x{location.Rva:X8}\nFile growth: {output.Length - original.Length:N0} bytes\n" +
            (method == InsertionMethod.NewSection ? $"Section raw allocation: {reparsed.GetSection(location.Section)!.RawSize:N0} bytes\nSection permissions: R-X\n" :
                $"Eligible candidates: {caves.Count}\nSelected capacity: {location.Capacity:N0} bytes\nRemaining capacity: {location.Capacity - size:N0} bytes\n" + string.Join("\n", caves.Select(c => $"Candidate {c.Label} · offset 0x{c.Offset:X8}")) + "\n");
        string report = $"BINARYSCALPEL · {label.ToUpperInvariant()} REPORT\nVersion: {BuildIdentity.Version}\nFile: {document.Path}\nSource SHA-256: {document.Sha256}\nPayload: {kind}, {payload.Length} bytes\nPayload SHA-256: {Convert.ToHexString(SHA256.HashData(payload))}\n" + placementReport +
            string.Join("\n\n", steps.Select(s => $"{s.Number} {s.Title}\n{s.Detail}")) + $"\nOutput SHA-256: {Convert.ToHexString(SHA256.HashData(output))}\n";
        return new(document, analysis, (byte[])payload.Clone(), output, report, steps, [], [], changes, changed, kind)
        { Method = method, Placement = location, CaveCandidates = caves, SectionRawSize = reparsed.GetSection(location.Section)!.RawSize };
    }

    private static uint Align(uint value, uint alignment)
    {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0) throw new InvalidOperationException("Invalid PE alignment.");
        return checked((value + alignment - 1) / alignment * alignment);
    }
}
