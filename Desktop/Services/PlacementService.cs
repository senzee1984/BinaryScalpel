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

/// <summary>Python Methods 1/2: hook JMP → restored instructions → payload → JMP back.</summary>
public static class PlacementService
{
    public static string DefaultSectionName(BinaryDocument document) =>
        Enumerable.Range(0, 100).Select(i => i == 0 ? ".hook" : $".hook{i}").First(n => document.Analyzer.GetSection(n) is null);

    public static Placement Locate(BinaryDocument document, InsertionMethod method, int payloadSize, CancellationToken token,
        string? sectionName = null, uint? caveRva = null, uint? hookRva = null)
    {
        var hook = TrampolineService.ReadHook(document, hookRva ?? document.Analyzer.GetEntryPointRva(), token);
        int needed = RequiredSpace(hook, payloadSize);
        if (method == InsertionMethod.NewSection)
        {
            var location = NewSection(document, needed, sectionName);
            CheckReach(hook, location, payloadSize);
            return location;
        }
        if (method != InsertionMethod.CodeCave) throw new ArgumentException("Choose a placement method.");
        return ChooseCave(FindCaves(document, payloadSize, token, hook.Rva), needed, caveRva);
    }

    private static int RequiredSpace(HookSite hook, int payloadSize)
    {
        if (payloadSize is <= 0 or > 16 * 1024 * 1024) throw new ArgumentException("Payload size is out of range.");
        return checked(hook.OverwriteSize + payloadSize + 5);
    }

    private static Placement NewSection(BinaryDocument document, int needed, string? sectionName)
    {
        var pe = document.Analyzer;
        var header = pe.PeFile.OptionalHeader;
        if (header.SectionAlignment < 4096 || header.FileAlignment < 512 || header.FileAlignment > 65536)
            throw new InvalidOperationException("This image has an unsupported section alignment.");
        var last = pe.Sections.Last();
        uint rva = Align(checked(last.Rva + last.VirtualSize), header.SectionAlignment);
        uint offset = Align(checked(last.RawOffset + last.RawSize), header.FileAlignment);
        if (pe.Sections.Any(s => (ulong)s.Rva + Math.Max(s.VirtualSize, s.RawSize) > rva || (ulong)s.RawOffset + s.RawSize > offset))
            throw new InvalidOperationException("The section layout is not ordered or would overlap the new section.");
        string name = sectionName ?? DefaultSectionName(document);
        if (name.Length is < 1 or > 8 || name.Any(c => c < '!' || c > '~' || c == '/'))
            throw new InvalidOperationException("Section name must contain 1–8 printable ASCII characters, without spaces or '/'.");
        if (pe.GetSection(name) is not null) throw new InvalidOperationException($"Section '{name}' already exists. Choose another name.");
        return new(rva, offset, needed, name);
    }

    private static Placement ChooseCave(IReadOnlyList<Placement> caves, int needed, uint? rva) =>
        (rva is null ? caves.FirstOrDefault() : caves.FirstOrDefault(c => c.Rva == rva)) ??
        throw new InvalidOperationException(rva is null
            ? $"No candidate can hold {needed:N0} bytes (restored instructions + payload + return jump). Try New section or a smaller payload."
            : $"The selected cave at 0x{rva:X8} cannot hold this trampoline. Find candidates again or choose Automatic.");

    public static IReadOnlyList<Placement> FindCaves(BinaryDocument document, int payloadSize, CancellationToken token, uint? hookRva = null)
    {
        var hook = TrampolineService.ReadHook(document, hookRva ?? document.Analyzer.GetEntryPointRva(), token);
        int needed = RequiredSpace(hook, payloadSize);
        var pe = document.Analyzer;
        var result = new List<Placement>();
        var text = pe.GetTextSection();
        IReadOnlyList<(uint Rva, int Size)> padding = [];
        if (text is not null)
        {
            lock (document.AnalysisLock)
            {
                if (document.PlacementPadding is null)
                {
                    var scan = document.Engine.Analyze(text.Rva, 1, cancellationToken: token);
                    var merged = new List<(uint Rva, int Size)>();
                    foreach (var region in scan.PaddingRegions.OrderBy(p => p.Rva))
                        if (merged.Count > 0 && (ulong)merged[^1].Rva + (uint)merged[^1].Size == region.Rva)
                            merged[^1] = (merged[^1].Rva, checked(merged[^1].Size + region.Size));
                        else merged.Add(region);
                    document.PlacementPadding = merged;
                }
                padding = document.PlacementPadding;
            }
        }
        // Match the prototype's zero/CC scan across readable or executable sections.
        // Clip .text candidates to instruction-aware padding: immediate/disp32 zero bytes
        // are part of live instructions, even when adjacent to a long padding run.
        // These remain heuristic candidates, not a proof that the bytes are unused.
        foreach (var cave in pe.FindCodeCaves(needed))
        {
            token.ThrowIfCancellationRequested();
            var section = pe.GetSection(cave.SectionName)!;
            ulong limit = Math.Min((ulong)section.Rva + Align(section.VirtualSize, pe.PeFile.OptionalHeader.SectionAlignment),
                Math.Min((ulong)section.Rva + section.RawSize, pe.PeFile.OptionalHeader.SizeOfImage));
            foreach (var other in pe.Sections.Where(s => s.Rva > section.Rva)) limit = Math.Min(limit, other.Rva);
            if (cave.Rva >= limit || cave.FileOffset >= pe.RawData.Length) continue;
            int capacity = checked((int)Math.Min((ulong)cave.Size, Math.Min(limit - cave.Rva, (ulong)pe.RawData.Length - cave.FileOffset)));
            if (capacity < needed) continue;
            if (section.Rva != text?.Rva) AddCandidate(cave.Rva, cave.FileOffset, capacity, cave.SectionName);
            else
            {
                int low = 0, high = padding.Count;
                while (low < high)
                {
                    int middle = low + (high - low) / 2;
                    if ((ulong)padding[middle].Rva + (uint)padding[middle].Size <= cave.Rva) low = middle + 1;
                    else high = middle;
                }
                ulong caveEnd = (ulong)cave.Rva + (uint)capacity;
                for (int i = low; i < padding.Count && padding[i].Rva < caveEnd; i++)
                {
                    uint begin = Math.Max(cave.Rva, padding[i].Rva);
                    ulong stop = Math.Min(caveEnd, (ulong)padding[i].Rva + (uint)padding[i].Size);
                    AddCandidate(begin, cave.FileOffset + begin - cave.Rva, checked((int)(stop - begin)), cave.SectionName);
                }
            }
        }
        return result.OrderByDescending(c => c.Capacity).ThenBy(c => c.Rva).ToArray();

        void AddCandidate(uint rva, uint offset, int capacity, string section)
        {
            if (capacity < needed || rva < hook.ReturnRva && (ulong)rva + (uint)capacity > hook.Rva) return;
            if (pe.PeFile.OptionalHeader.DataDirectories.Where((_, i) => i != 4).Any(d => d.VirtualAddress != 0 &&
                rva < (ulong)d.VirtualAddress + d.Size && (ulong)rva + (uint)capacity > d.VirtualAddress)) return;
            var location = new Placement(rva, offset, capacity, section);
            try { CheckReach(hook, location, payloadSize); }
            catch (InvalidOperationException) { return; }
            result.Add(location);
        }
    }

    private static void CheckReach(HookSite hook, Placement location, int payloadSize)
    {
        TrampolineService.Jump(hook.Rva, location.Rva);
        TrampolineService.Relocate(hook, location.Rva);
        TrampolineService.Jump(checked(location.Rva + (uint)(hook.OverwriteSize + payloadSize)), hook.ReturnRva);
    }

    public static PreparedEdit Prepare(BinaryDocument document, InsertionMethod method, byte[] payload, string kind,
        IProgress<string> progress, CancellationToken token, string? sectionName = null, uint? caveRva = null, uint? hookRva = null)
    {
        var hook = TrampolineService.ReadHook(document, hookRva ?? document.Analyzer.GetEntryPointRva(), token);
        int size = RequiredSpace(hook, payload.Length);
        progress.Report("Planning the inline trampoline…");
        var caves = method == InsertionMethod.CodeCave ? FindCaves(document, payload.Length, token, hook.Rva) : [];
        var location = method == InsertionMethod.CodeCave ? ChooseCave(caves, size, caveRva) :
            Locate(document, method, payload.Length, token, sectionName, hookRva: hook.Rva);
        var trampoline = new TrampolineInfo(hook, location.Rva, TrampolineService.Relocate(hook, location.Rva), payload.Length);
        byte[] jumpOut = TrampolineService.Jump(hook.Rva, location.Rva);
        byte[] jumpBack = TrampolineService.Jump(checked(location.Rva + (uint)size - 5), hook.ReturnRva);
        var pe = document.Analyzer; byte[] original = pe.RawData;
        int nt = checked((int)BinaryPrimitives.ReadUInt32LittleEndian(original.AsSpan(0x3c)));
        int opt = nt + 24;
        int table = opt + BinaryPrimitives.ReadUInt16LittleEndian(original.AsSpan(nt + 20));
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(original.AsSpan(nt + 6));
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
            int overlayStart = checked((int)location.Offset);
            int overlaySize = Math.Max(0, original.Length - overlayStart);
            output = new byte[checked(overlayStart + (int)rawSize + overlaySize)];
            original.AsSpan(0, Math.Min(overlayStart, original.Length)).CopyTo(output);
            if (overlaySize > 0) original.AsSpan(overlayStart).CopyTo(output.AsSpan(overlayStart + (int)rawSize));
            Encoding.ASCII.GetBytes(location.Section).CopyTo(output, next);
            // The prototype sets both VirtualSize and RawSize to the aligned allocation.
            Write32(next + 8, rawSize); Write32(next + 12, location.Rva);
            Write32(next + 16, rawSize); Write32(next + 20, location.Offset);
            Write32(next + 36, 0x60000020);
            BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(nt + 6), checked((ushort)(count + 1)));
            Write32(opt + 56, Align(checked(location.Rva + rawSize), pe.PeFile.OptionalHeader.SectionAlignment));
            if (overlaySize > 0 && pe.PeFile.OptionalHeader.DataDirectories.Count > 4)
            {
                uint certificateOffset = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(opt + 112 + 4 * 8));
                if (certificateOffset >= location.Offset) Write32(opt + 112 + 4 * 8, checked(certificateOffset + rawSize));
            }
        }
        else
        {
            output = (byte[])original.Clone();
            for (int i = 0; i < count; i++)
            {
                int h = table + i * 40;
                uint start = BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(h + 12));
                if (start != pe.GetSection(location.Section)!.Rva) continue;
                Write32(h + 8, Math.Max(BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(h + 8)), checked(location.Rva - start + (uint)size)));
                Write32(h + 36, BinaryPrimitives.ReadUInt32LittleEndian(output.AsSpan(h + 36)) | 0x20000000);
            }
        }
        token.ThrowIfCancellationRequested();
        // Respect the whitepaper/prototype order: restored originals, payload, jump back.
        trampoline.RestoredBytes.CopyTo(output, checked((int)location.Offset));
        payload.CopyTo(output, checked((int)location.Offset + hook.OverwriteSize));
        jumpBack.CopyTo(output, checked((int)location.Offset + size - 5));
        output.AsSpan((int)hook.Offset, hook.OverwriteSize).Fill(0x90);
        jumpOut.CopyTo(output, checked((int)hook.Offset));
        // AddressOfEntryPoint is deliberately unchanged, even when hooking the entry itself.
        var reparsed = new PeAnalyzer(output);
        if (reparsed.GetEntryPointRva() != pe.GetEntryPointRva() || reparsed.RvaToOffset(location.Rva) != location.Offset ||
            reparsed.GetSectionForRva(location.Rva)?.IsExecutable != true ||
            reparsed.Sections.Count != pe.Sections.Count + (method == InsertionMethod.NewSection ? 1 : 0) ||
            !output.AsSpan((int)location.Offset + hook.OverwriteSize, payload.Length).SequenceEqual(payload) ||
            !output.AsSpan((int)hook.Offset, 5).SequenceEqual(jumpOut))
            throw new InvalidOperationException("Trampoline verification failed.");
        foreach (var s in pe.Sections)
        {
            var after = reparsed.GetSection(s.Name)!;
            uint expectedFlags = method == InsertionMethod.CodeCave && s.Name == location.Section ? s.Characteristics | 0x20000000 : s.Characteristics;
            if (s.Rva != after.Rva || s.RawOffset != after.RawOffset || s.RawSize != after.RawSize || after.Characteristics != expectedFlags)
                throw new InvalidOperationException("An existing section moved or has unexpected permissions.");
        }
        var changes = new List<ChangeRow>(); int changed = 0;
        for (int i = 0; i < output.Length;)
        {
            if ((i & 0xFFFF) == 0) token.ThrowIfCancellationRequested();
            if (i < original.Length && original[i] == output[i]) { i++; continue; }
            int start = i;
            while (i < output.Length && (i >= original.Length || original[i] != output[i]) && i - start < 16) { changed++; i++; }
            if (changes.Count < 2000) changes.Add(new($"0x{start:X8}", start >= original.Length ? "—" : Convert.ToHexString(original.AsSpan(start, Math.Min(i, original.Length) - start)), Convert.ToHexString(output.AsSpan(start, i - start)), start >= original.Length ? "Added bytes" : "Changed bytes"));
        }
        string label = method == InsertionMethod.NewSection ? "New section" : "Code cave";
        var placedSection = reparsed.GetSection(location.Section)!;
        string permissions = $"{(placedSection.IsReadable ? "R" : "–")}{(placedSection.IsWritable ? "W" : "–")}{(placedSection.IsExecutable ? "X" : "–")}";
        NarrativeStep[] steps = [
            new("01", "Redirect the selected hook", $"RVA 0x{hook.Rva:X8}: 5-byte JMP + {hook.OverwriteSize - 5} NOP bytes replace {hook.OverwriteSize} complete instruction bytes. PE entry remains 0x{pe.GetEntryPointRva():X8}."),
            new("02", "Restore instructions, then run the payload", $"At 0x{location.Rva:X8}: {hook.OverwriteSize} relocated instruction bytes, then {payload.Length:N0} payload bytes at 0x{trampoline.PayloadRva:X8}. rel32 and RIP-relative disp32 operands retain their targets."),
            new("03", "Jump back after the overwritten instructions", $"5-byte JMP to 0x{hook.ReturnRva:X8}. Detached space: {size:N0} B. Hook + detached footprint: {trampoline.TotalFootprint:N0} B, before file alignment."),
            new("04", "Review runtime assumptions", "Payload must preserve required state and fall through. Short branches are rejected as in the prototype. Restored control transfers may bypass the payload; incoming targets inside the overwritten span and unwind behavior require review. Cave discovery is a zero/CC heuristic, not proof of unused space.")];
        var analysis = new ImpactAnalysis { InsertionRva = hook.Rva, InsertionSize = payload.Length, AffectedRangeStart = hook.Rva,
            AffectedRangeEnd = hook.ReturnRva, AvailablePadding = method == InsertionMethod.CodeCave ? location.Capacity : 0 };
        string placementReport = $"Method: {(method == InsertionMethod.NewSection ? 1 : 2)}\nHook RVA: 0x{hook.Rva:X8}\nHook file offset: 0x{hook.Offset:X8}\nOverwritten instructions: {hook.OverwriteSize} bytes\nOriginal bytes: {Convert.ToHexString(hook.OriginalBytes)}\nRelocated bytes: {Convert.ToHexString(trampoline.RestoredBytes)}\n" +
            $"Section: {location.Section}\nTrampoline RVA: 0x{location.Rva:X8}\nTrampoline file offset: 0x{location.Offset:X8}\nPayload RVA: 0x{trampoline.PayloadRva:X8}\nReturn RVA: 0x{hook.ReturnRva:X8}\nDetached space: {hook.OverwriteSize} restored + {payload.Length} payload + 5 return jump = {size} bytes\nTotal footprint: {hook.OverwriteSize} hook + {size} detached = {trampoline.TotalFootprint} bytes\n" +
            $"PE entry point (unchanged): 0x{pe.GetEntryPointRva():X8}\nSection permissions: {permissions}\nFile growth: {output.Length - original.Length:N0} bytes\n" +
            (method == InsertionMethod.NewSection ? $"Section raw allocation: {placedSection.RawSize:N0} bytes\nOverlay is preserved after the new section; its Security directory file offset follows it.\n" :
                $"Eligible candidates: {caves.Count}\nSelected capacity: {location.Capacity:N0} bytes\nRemaining capacity: {location.Capacity - size:N0} bytes\nExecute permission is added to the selected section if needed.\n" + string.Join("\n", caves.Select(c => $"Candidate {c.Label} · offset 0x{c.Offset:X8}")) + "\n");
        string report = $"BINARYSCALPEL · {label.ToUpperInvariant()} REPORT\nVersion: {BuildIdentity.Version}\nFile: {document.Path}\nSource SHA-256: {document.Sha256}\nPayload: {kind}, {payload.Length} bytes\nPayload SHA-256: {Convert.ToHexString(SHA256.HashData(payload))}\n" + placementReport +
            string.Join("\n\n", steps.Select(s => $"{s.Number} {s.Title}\n{s.Detail}")) + $"\nOutput SHA-256: {Convert.ToHexString(SHA256.HashData(output))}\n";
        return new(document, analysis, (byte[])payload.Clone(), output, report, steps, [], [], changes, changed, kind)
        { Method = method, Placement = location, Trampoline = trampoline, CaveCandidates = caves, SectionRawSize = placedSection.RawSize, PlacementPermissions = permissions };
    }

    private static uint Align(uint value, uint alignment)
    {
        if (alignment == 0 || (alignment & (alignment - 1)) != 0) throw new InvalidOperationException("Invalid PE alignment.");
        return checked((value + alignment - 1) / alignment * alignment);
    }
}
