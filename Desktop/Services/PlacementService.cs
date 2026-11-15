using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Models;
using BinaryScalpel.Models;

namespace BinaryScalpel.Desktop.Services;

public enum InsertionMethod { InPlace, NewSection, CodeCave }
public sealed record Placement(uint Rva, uint Offset, int Capacity, string Section);

/// <summary>Entry-point demo methods. Existing instructions are never relocated.</summary>
public static class PlacementService
{
    public static Placement Locate(BinaryDocument document, InsertionMethod method, int payloadSize, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!WorkbenchService.SupportsInsertion(document)) throw new NotSupportedException("Editing requires a native AMD64 image.");
        var pe = document.Analyzer;
        if (((ushort)pe.PeFile.FileHeader.Characteristics & 0x2000) != 0 || pe.IsGuiApplication() == false && pe.GetSubsystemName() != "Windows Console")
            throw new NotSupportedException("The auxiliary methods support native Windows EXEs only.");
        uint ep = pe.GetEntryPointRva();
        if (ep == 0 || pe.GetSectionForRva(ep)?.IsExecutable != true)
            throw new InvalidOperationException("The demo methods require an executable original entry point.");
        int needed = checked(payloadSize + 5); // rel32 jump back to the original entry point
        if (method == InsertionMethod.NewSection)
        {
            var header = pe.PeFile.OptionalHeader;
            if (header.SectionAlignment < 4096 || header.FileAlignment < 512 || header.FileAlignment > 65536)
                throw new InvalidOperationException("This image has an unsupported section alignment.");
            uint end = pe.Sections.Max(s => checked(s.Rva + Math.Max(s.VirtualSize, s.RawSize)));
            uint rva = Align(Math.Max(end, header.SizeOfImage), header.SectionAlignment);
            string name = Enumerable.Range(0, 100).Select(i => i == 0 ? ".bsc" : $".bsc{i}").First(n => pe.GetSection(n) is null);
            return new(rva, Align(checked((uint)pe.RawData.Length), header.FileAlignment), needed, name);
        }
        if (method != InsertionMethod.CodeCave) throw new ArgumentException("Choose a placement method.");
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
        foreach (var region in candidates.OrderByDescending(p => p.Size))
        {
            token.ThrowIfCancellationRequested();
            if (region.Size < needed || region.Rva <= ep && (ulong)ep < (ulong)region.Rva + (uint)needed) continue;
            uint? offset = pe.RvaToOffset(region.Rva);
            if (offset is null || (ulong)offset + (uint)needed > (ulong)pe.RawData.Length) continue;
            if (functions.Any(f => region.Rva < f.EndRva && (ulong)region.Rva + (uint)needed > f.StartRva)) continue;
            if (pe.PeFile.OptionalHeader.DataDirectories.Where((_, i) => i != 4).Any(d => d.VirtualAddress != 0 &&
                region.Rva < (ulong)d.VirtualAddress + d.Size && (ulong)region.Rva + (uint)needed > d.VirtualAddress)) continue;
            bool padding = true;
            foreach (byte b in pe.RawData.AsSpan((int)offset.Value, needed)) if (b is not (0 or 0xCC)) { padding = false; break; }
            if (padding) return new(region.Rva, offset.Value, region.Size, text.Name);
        }
        throw new InvalidOperationException($"No eligible executable cave can hold {needed:N0} bytes (payload + 5-byte return jump). Try New section or a smaller payload.");
    }

    public static PreparedEdit Prepare(BinaryDocument document, InsertionMethod method, byte[] payload, string kind,
        IProgress<string> progress, CancellationToken token)
    {
        if (payload.Length is <= 0 or > 16 * 1024 * 1024) throw new ArgumentException("Payload size is out of range.");
        progress.Report("Finding payload placement…");
        var location = Locate(document, method, payload.Length, token);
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
            new("04", "Runtime scope", "Startup demo for native EXEs. TLS callbacks run before the entry point. Signatures are not renewed; payload unwinding and arbitrary interior hooks are not supported.")];
        var analysis = new ImpactAnalysis { InsertionRva = location.Rva, InsertionSize = payload.Length, AffectedRangeStart = location.Rva,
            AffectedRangeEnd = checked(location.Rva + (uint)size), AvailablePadding = method == InsertionMethod.CodeCave ? location.Capacity : 0 };
        string report = $"BINARYSCALPEL · {label.ToUpperInvariant()} REPORT\nVersion: {BuildIdentity.Version}\nFile: {document.Path}\nSource SHA-256: {document.Sha256}\nPayload: {kind}, {payload.Length} bytes\nPayload SHA-256: {Convert.ToHexString(SHA256.HashData(payload))}\n" +
            string.Join("\n\n", steps.Select(s => $"{s.Number} {s.Title}\n{s.Detail}")) + $"\nOutput SHA-256: {Convert.ToHexString(SHA256.HashData(output))}\n";
        return new(document, analysis, (byte[])payload.Clone(), output, report, steps, [], [], changes, changed, kind) { Method = method };
    }

    private static uint Align(uint value, uint alignment)
    {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0) throw new InvalidOperationException("Invalid PE alignment.");
        return checked((value + alignment - 1) / alignment * alignment);
    }
}
