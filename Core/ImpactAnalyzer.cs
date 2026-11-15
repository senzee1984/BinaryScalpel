using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

/// <summary>
/// Analyzes the impact of inserting bytes at a specific location.
/// Implements the Segmented Absorption algorithm.
/// </summary>
public class ImpactAnalyzer
{
    private readonly PeAnalyzer _analyzer;
    private readonly IcedDisassembler _disassembler;
    private readonly byte[] _rawData;

    public ImpactAnalyzer(PeAnalyzer analyzer)
    {
        _analyzer = analyzer;
        _disassembler = new IcedDisassembler(analyzer);
        _rawData = analyzer.RawData;
    }

    /// <summary>
    /// Analyze the full impact of inserting bytes at the given RVA.
    /// </summary>
    public ImpactAnalysis Analyze(uint insertionRva, int insertionSize, bool debug = false,
        CancellationToken cancellationToken = default, IProgress<string>? progress = null)
    {
        if (!_analyzer.Is64Bit || (ushort)_analyzer.PeFile.FileHeader.Machine != 0x8664)
            throw new NotSupportedException("Insertion supports native AMD64 PE images only.");
        if (insertionSize <= 0) throw new ArgumentOutOfRangeException(nameof(insertionSize), "Insertion size must be positive.");
        var text = _analyzer.GetTextSection() ?? throw new InvalidOperationException("No executable section found.");
        if (insertionRva < text.Rva || insertionRva >= (long)text.Rva + text.VirtualSize)
            throw new ArgumentException($"RVA 0x{insertionRva:X} is outside the code section.");
        var boundary = CheckInstructionBoundary(insertionRva);
        if (!boundary.IsBoundary)
            throw new InvalidOperationException($"RVA 0x{insertionRva:X} splits an instruction. Choose 0x{boundary.SuggestedBefore:X} or 0x{boundary.SuggestedAfter:X}.");
        progress?.Report("Finding padding and planning displacement zones…");
        cancellationToken.ThrowIfCancellationRequested();
        var (end, padding, regions, zones, segmented) = FindAffectedRangeEnd(insertionRva, insertionSize, text);
        var analysis = new ImpactAnalysis {
            InsertionRva = insertionRva, InsertionSize = insertionSize,
            AffectedRangeStart = insertionRva, AffectedRangeEnd = end,
            AvailablePadding = padding, NeedsSectionExpansion = insertionSize > padding,
            PaddingRegions = regions, TrailingPadding = Math.Max(0, (int)text.RawSize - (int)text.VirtualSize),
            ShiftZones = zones, UseSegmentedAbsorption = segmented
        };
        int Shift(uint rva) => GetShiftForRva(rva, zones, text);
        int TargetShift(Reference r) => AddressMapping.IsExclusiveEnd(r.RefType)
            ? AddressMapping.EndShift(Shift, zones, r.TargetRva) : Shift(r.TargetRva);
        progress?.Report("Discovering code, metadata and table references…");
        cancellationToken.ThrowIfCancellationRequested();
        var jumpTables = _disassembler.CollectJumpTableReferences();
        var inlineBytes = new HashSet<uint>();
        foreach (var r in jumpTables.Where(r => r.LocationRva >= text.Rva && r.LocationRva < text.Rva + text.VirtualSize))
            for (uint b = r.LocationRva; b < r.LocationRva + r.RefSize; b++) inlineBytes.Add(b);
        foreach (var r in _disassembler.CollectCodeReferences(filterInsertionRva: insertionRva))
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (r.TargetRva >= _analyzer.PeFile.OptionalHeader.SizeOfImage ||
                Enumerable.Range(0, r.RefSize).Any(i => inlineBytes.Contains(r.LocationRva + (uint)(r.RefOffset + i))))
            { analysis.CodeRefsInDataSkipped++; continue; }
            if (r.TargetRva == insertionRva && r.RefType != RefType.RipRelative) analysis.RefsToInsertionPoint.Add(r);
            if (Shift(r.LocationRva) == Shift(r.TargetRva)) continue;
            if (r.RefType == RefType.RipRelative) analysis.RipRelativeRefs.Add(r);
            else if (r.RefSize == 1 && ShortJumpWillOverflow(r, zones)) analysis.ShortJumpsNeedingExpansion.Add(r);
            else analysis.RelativeRefs.Add(r);
        }
        var claimed = new HashSet<uint>();
        bool Claim(Reference r)
        {
            uint first = r.LocationRva + (uint)r.RefOffset;
            if (Enumerable.Range(0, r.RefSize).Any(i => claimed.Contains(first + (uint)i)))
            { analysis.DuplicateClaimsSkipped++; return false; }
            for (uint i = 0; i < r.RefSize; i++) claimed.Add(first + i);
            return true;
        }
        foreach (var r in _analyzer.CollectPdataReferences()
            .Concat(_analyzer.CollectUnwindHandlerReferences()).Concat(_analyzer.CollectUnwindExtraReferences())
            .Concat(_analyzer.CollectVolatileMetadataReferences()).Concat(_analyzer.CollectExportReferences())
            .Concat(_analyzer.CollectTlsReferences()))
        {
            if (!Claim(r)) continue;
            if (AddressMapping.IsExclusiveEnd(r.RefType) && r.TargetRva == insertionRva) continue;
            if (r.RefType == RefType.VolatileRangeSize ? TargetShift(r) != Shift(r.AuxRva) : TargetShift(r) != 0)
                analysis.MetadataRefs.Add(r);
        }
        foreach (var r in _analyzer.CollectRelocationReferences())
        {
            if (!Claim(r)) continue;
            if (Shift(r.LocationRva) != 0) analysis.RelocsInMovedCode.Add(r);
            else if (Shift(r.TargetRva) > 0) analysis.AbsoluteRefs.Add(r);
        }
        var (cfgRefs, cfgInfo) = _analyzer.CollectCfgReferences();
        analysis.CfgInfo = cfgInfo;
        foreach (var r in cfgRefs)
            if (Claim(r) && Shift(r.TargetRva) > 0) analysis.CfgRefs.Add(r);
        cancellationToken.ThrowIfCancellationRequested();
        var (relativeTables, unresolved) = _disassembler.CollectRelativeJumpTableReferences();
        foreach (var r in relativeTables)
            if (Shift(r.TargetRva) != Shift(r.AuxRva) && Claim(r)) analysis.JumpTableRefs.Add(r);
        foreach (var item in unresolved)
        {
            var fn = _analyzer.FunctionContaining(item.Rva) ?? (item.Rva, item.Rva + 1);
            if (fn.Item2 > insertionRva && fn.Item1 < end) analysis.UnresolvedRelativeTables.Add(item);
        }
        foreach (var r in _disassembler.CollectDisp32TextReferences().Concat(jumpTables)
            .Concat(_disassembler.CollectFunctionPointerReferences()).Concat(_disassembler.CollectVaPointerReferences()))
            if (Shift(r.TargetRva) > 0 && Claim(r)) analysis.JumpTableRefs.Add(r);
        progress?.Report("Checking range limits, ownership and short branches…");
        _disassembler.ReleaseTransientDecodeState();
        cancellationToken.ThrowIfCancellationRequested();
        AssessFeasibility(analysis, text);
        if (analysis.RelocsInMovedCode.Count > 0)
        {
            analysis.IsFeasible = false;
            analysis.BlockingReasons.Add($"{analysis.RelocsInMovedCode.Count} relocation storage location(s) would move. Rebuilding .reloc is not supported.");
        }
        if (analysis.UnresolvedRelativeTables.Count > 0)
        {
            analysis.IsFeasible = false;
            analysis.BlockingReasons.Add($"{analysis.UnresolvedRelativeTables.Count} relative switch table(s) in moved code could not be resolved exactly.");
        }
        return analysis;
    }

    private (uint affectedEnd, int totalPadding, List<(uint, int)> paddingRegions, List<ShiftZone> shiftZones, bool useSegmented)
        FindAffectedRangeEnd(uint insertionRva, int insertionSize, SectionInfo text)
    {
        uint textStart = text.Rva;
        uint textEnd = textStart + text.VirtualSize;
        uint rawOffset = text.RawOffset;
        uint rawSize = text.RawSize;
        uint virtualSize = text.VirtualSize;

        var textOffset = _analyzer.RvaToOffset(textStart);
        if (textOffset == null)
            return (textEnd, 0, new(), new(), false);

        int sectionDataLen = (int)Math.Min(rawSize, _rawData.Length - textOffset.Value);
        var sectionData = new byte[sectionDataLen];
        Array.Copy(_rawData, textOffset.Value, sectionData, 0, sectionDataLen);

        int insertionOffset = (int)(insertionRva - textStart);

        // Get jump table regions for exclusion
        var jumpTableRefs = _disassembler.CollectJumpTableReferences();
        var excludedRegions = new List<(uint Rva, int Size)>();
        if (jumpTableRefs.Count > 0)
        {
            var sortedRefs = jumpTableRefs.Where(r => r.LocationRva >= textStart && r.LocationRva < textEnd)
                                          .OrderBy(r => r.LocationRva)
                                          .ToList();
            uint? currentStart = null;
            uint currentEnd = 0;

            foreach (var r in sortedRefs)
            {
                if (currentStart == null)
                {
                    currentStart = r.LocationRva;
                    currentEnd = r.LocationRva + 4;
                }
                else if (r.LocationRva <= currentEnd)
                {
                    currentEnd = Math.Max(currentEnd, r.LocationRva + 4);
                }
                else
                {
                    excludedRegions.Add((currentStart.Value, (int)(currentEnd - currentStart.Value)));
                    currentStart = r.LocationRva;
                    currentEnd = r.LocationRva + 4;
                }
            }
            if (currentStart != null)
                excludedRegions.Add((currentStart.Value, (int)(currentEnd - currentStart.Value)));
        }

        // Find safe padding regions
        var paddingRegions = FindSafePaddingRegions(sectionData, insertionOffset, textStart, excludedRegions, (int)virtualSize);

        // Add section tail padding
        int sectionTailPadding = Math.Max(0, (int)rawSize - (int)virtualSize);
        if (sectionTailPadding > 0)
        {
            uint tailRva = textStart + virtualSize;
            paddingRegions.Add((tailRva, sectionTailPadding));
        }

        int totalPadding = paddingRegions.Sum(p => p.Size);

        if (totalPadding < insertionSize)
            return (textEnd, totalPadding, paddingRegions, new(), false);

        // Calculate internal padding (excluding section tail)
        int internalPadding = sectionTailPadding > 0
            ? paddingRegions.Take(paddingRegions.Count - 1).Sum(p => p.Size)
            : paddingRegions.Sum(p => p.Size);

        bool useSegmented = internalPadding > 0 && totalPadding >= insertionSize;

        if (useSegmented)
        {
            // Build shift zones
            var shiftZones = new List<ShiftZone>();
            int remaining = insertionSize;
            var absorptions = new List<(uint Rva, int Size, int Absorbed)>();

            var regionsToUse = paddingRegions;

            foreach (var (rva, size) in regionsToUse)
            {
                if (remaining <= 0) break;
                int absorbed = Math.Min(size, remaining);
                absorptions.Add((rva, size, absorbed));
                remaining -= absorbed;
            }

            uint zoneStartRva = insertionRva;
            for (int i = 0; i < absorptions.Count; i++)
            {
                var (paddingRva, paddingSize, absorbed) = absorptions[i];
                int zoneShift = absorptions.Skip(i).Sum(a => a.Absorbed);

                shiftZones.Add(new ShiftZone
                {
                    StartRva = zoneStartRva,
                    EndRva = paddingRva,
                    ShiftAmount = zoneShift,
                    AbsorbingPaddingRva = paddingRva,
                    AbsorbingPaddingSize = absorbed
                });

                zoneStartRva = paddingRva + (uint)paddingSize;
            }

            uint affectedEnd = shiftZones.Count > 0
                ? shiftZones[^1].AbsorbingPaddingRva + (uint)shiftZones[^1].AbsorbingPaddingSize
                : insertionRva + (uint)insertionSize;

            return (affectedEnd, totalPadding, paddingRegions, shiftZones, true);
        }
        else
        {
            // Simple whole-shift
            int actualCodeEnd = sectionData.Length;
            for (int j = sectionData.Length - 1; j >= insertionOffset; j--)
            {
                if (!IsPaddingByte(sectionData[j]))
                {
                    actualCodeEnd = j + 1;
                    break;
                }
            }

            uint affectedEndRva = textStart + (uint)actualCodeEnd;
            var shiftZones = new List<ShiftZone>
            {
                new ShiftZone
                {
                    StartRva = insertionRva,
                    EndRva = affectedEndRva,
                    ShiftAmount = insertionSize,
                    AbsorbingPaddingRva = affectedEndRva,
                    AbsorbingPaddingSize = insertionSize
                }
            };

            return (affectedEndRva + (uint)insertionSize, totalPadding, paddingRegions, shiftZones, false);
        }
    }

    private List<(uint Rva, int Size)> FindSafePaddingRegions(byte[] sectionData, int startOffset,
                                                               uint textStartRva, List<(uint Rva, int Size)> excludedRegions, int scanEnd)
    {
        var safePaddingRegions = new List<(uint, int)>();
        var excludedRvas = new HashSet<uint>();

        foreach (var (rva, size) in excludedRegions)
        {
            for (uint r = rva; r < rva + size; r++)
                excludedRvas.Add(r);
        }

        // Disassemble to find instruction boundaries
        var instructionEnds = new HashSet<int>();
        var terminatorEnds = new HashSet<int>();
        var terminators = new HashSet<string> { "ret", "retn", "retf", "jmp", "int3", "ud2", "hlt" };

        int maxScanSize = Math.Min(Math.Min(sectionData.Length, scanEnd) - startOffset, 1024 * 1024);
        var codeToScan = new byte[maxScanSize];
        Array.Copy(sectionData, startOffset, codeToScan, 0, maxScanSize);

        try
        {
            var codeReader = new Iced.Intel.ByteArrayCodeReader(codeToScan);
            var decoder = Iced.Intel.Decoder.Create(64, codeReader);
            decoder.IP = textStartRva + (uint)startOffset;

            while (decoder.IP < textStartRva + (uint)startOffset + (uint)maxScanSize)
            {
                var insn = decoder.Decode();
                if (insn.IsInvalid)
                    break;

                int relOffset = (int)(insn.IP - textStartRva - (uint)startOffset);
                int insnEndOffset = relOffset + insn.Length;
                instructionEnds.Add(insnEndOffset);

                string mnemonic = insn.Mnemonic.ToString().ToLower();
                if (terminators.Contains(mnemonic))
                    terminatorEnds.Add(insnEndOffset);
            }
        }
        catch { }

        // Independent function-seeded decoding is used only to reject/trim operands.
        var linearRanges = DecodeRanges(codeToScan, textStartRva + (uint)startOffset);
        var seededRanges = new List<(int Start, int End, bool IsCall)>();
        uint baseRva = textStartRva + (uint)startOffset;
        foreach (var (b, e) in _analyzer.GetFunctionRanges())
        {
            uint lo = Math.Max(b, baseRva), hi = Math.Min(e, baseRva + (uint)maxScanSize);
            if (lo >= hi) continue;
            int offset = (int)(lo - baseRva);
            foreach (var r in DecodeRanges(codeToScan.AsSpan(offset, (int)(hi - lo)).ToArray(), lo))
                seededRanges.Add((r.Start + offset, r.End + offset, r.IsCall));
        }
        seededRanges.Sort((a,b) => a.Start.CompareTo(b.Start));
        var callEnds = linearRanges.Concat(seededRanges).Where(r => r.IsCall).Select(r => r.End).ToHashSet();
        static (int Start, int End, bool IsCall)? Containing(List<(int Start, int End, bool IsCall)> list, int pos)
        {
            int lo=0, hi=list.Count-1;
            while(lo<=hi) { int m=(lo+hi)/2; if(list[m].Start<=pos) lo=m+1; else hi=m-1; }
            return hi>=0 && pos<list[hi].End ? list[hi] : null;
        }
        // Scan for padding
        const int minSafeCcAlways = 8;
        int i = 0;
        int scanLimit = Math.Min(maxScanSize, sectionData.Length - startOffset);

        while (i < scanLimit)
        {
            byte b = codeToScan[i];
            if (b != 0x00 && b != 0xCC)
            {
                i++;
                continue;
            }

            int paddingStart = i;
            var paddingBytes = new List<byte>();

            while (i < scanLimit && (codeToScan[i] == 0x00 || codeToScan[i] == 0xCC))
            {
                paddingBytes.Add(codeToScan[i]);
                i++;
            }

            int runEnd = i, runStart = paddingStart;
            for (int trim = 0; trim < 16; trim++)
            {
                int next = runStart;
                foreach(var ranges in new[] { linearRanges, seededRanges })
                    if(Containing(ranges, runStart) is { } hit && hit.Start < runStart) next=Math.Max(next, hit.End);
                if(next == runStart) break;
                runStart = next;
            }
            if(runStart >= runEnd) continue;
            while(Containing(seededRanges, runEnd-1) is { } last && last.Start>=runStart && last.End>runEnd)
                runEnd=last.Start;
            if(callEnds.Contains(runStart)) runStart++;
            if(runEnd<=runStart) continue;
            paddingBytes=paddingBytes.Skip(runStart-paddingStart).Take(runEnd-runStart).ToList();
            paddingStart=runStart;
            int paddingSize = paddingBytes.Count;
            uint paddingRva = textStartRva + (uint)startOffset + (uint)paddingStart;

            bool isSafe = false;
            bool atInstructionBoundary = instructionEnds.Contains(paddingStart);
            bool afterTerminator = terminatorEnds.Contains(paddingStart);
            bool allInt3 = paddingBytes.All(pb => pb == 0xCC);

            if (allInt3 && paddingSize >= minSafeCcAlways)
            {
                isSafe = true;
            }
            else if (allInt3 && paddingSize >= 2)
            {
                if (atInstructionBoundary || afterTerminator)
                    isSafe = true;
                else if (paddingStart >= 2)
                {
                    byte prev1 = codeToScan[paddingStart - 1];
                    byte prev2 = codeToScan[paddingStart - 2];
                    if (prev2 == 0x48 && prev1 == 0xB8)
                        isSafe = false;  // Likely movabs
                    else if (prev1 == 0xCD || prev1 == 0xCE || prev1 == 0xCF)
                        isSafe = false;  // Part of constant
                    else
                        isSafe = true;
                }
                else
                    isSafe = true;
            }
            else if (allInt3 && paddingSize == 1)
            {
                isSafe = atInstructionBoundary;
            }
            else if (atInstructionBoundary)
            {
                if (afterTerminator)
                    isSafe = true;
                else if (paddingSize >= 4 && paddingBytes.Contains(0x00))
                    isSafe = true;
            }
            else if (instructionEnds.Count == 0)
            {
                // Fallback
                if (allInt3 || (paddingSize >= 4 && paddingBytes.All(pb => pb == 0x00)))
                    isSafe = true;
            }

            // Check exclusions
            if (isSafe)
            {
                for (int off = 0; off < paddingSize; off++)
                {
                    if (excludedRvas.Contains(paddingRva + (uint)off))
                    {
                        isSafe = false;
                        break;
                    }
                }
            }

            if (isSafe)
                safePaddingRegions.Add((paddingRva, paddingSize));
        }

        return safePaddingRegions;
    }

    private int FindTrailingPadding(SectionInfo text)
    {
        var textOffset = _analyzer.RvaToOffset(text.Rva);
        if (textOffset == null)
            return 0;

        int rawSize = (int)text.RawSize;
        if (textOffset.Value + rawSize > _rawData.Length)
            rawSize = (int)(_rawData.Length - textOffset.Value);

        int paddingCount = 0;
        for (int i = (int)textOffset.Value + rawSize - 1; i >= (int)textOffset.Value; i--)
        {
            if (IsPaddingByte(_rawData[i]))
                paddingCount++;
            else
                break;
        }

        return paddingCount;
    }

    private bool ReferenceNeedsFixing(Reference r, List<ShiftZone> shiftZones)
    {
        if (shiftZones.Count == 0)
            return true;  // Conservative

        var text = _analyzer.GetTextSection();
        if (text == null)
            return false;

        int locShift = GetShiftForRva(r.LocationRva, shiftZones, text);
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        return locShift != targetShift;
    }

    public int GetShiftForRva(uint rva, List<ShiftZone> shiftZones, SectionInfo? text = null)
    {
        if (shiftZones.Count == 0)
            return 0;

        text ??= _analyzer.GetTextSection();
        if (text != null)
        {
            uint textStart = text.Rva;
            uint textEnd = textStart + text.VirtualSize;
            if (rva < textStart || rva >= textEnd)
                return 0;
        }

        if (rva < shiftZones[0].StartRva)
            return 0;

        for (int i = 0; i < shiftZones.Count; i++)
        {
            var zone = shiftZones[i];

            if (rva >= zone.StartRva && rva < zone.EndRva)
                return zone.ShiftAmount;

            uint paddingEnd = zone.AbsorbingPaddingRva + (uint)zone.AbsorbingPaddingSize;
            if (rva >= zone.AbsorbingPaddingRva && rva < paddingEnd)
                return zone.ShiftAmount;

            if (i + 1 < shiftZones.Count)
            {
                uint nextZoneStart = shiftZones[i + 1].StartRva;
                if (rva >= paddingEnd && rva < nextZoneStart)
                    return shiftZones[i + 1].ShiftAmount;
            }
        }

        var lastZone = shiftZones[^1];
        uint lastPaddingEnd = lastZone.AbsorbingPaddingRva + (uint)lastZone.AbsorbingPaddingSize;
        if (rva >= lastPaddingEnd)
            return 0;

        return 0;
    }

    private bool ShortJumpWillOverflow(Reference r, List<ShiftZone> zones)
    {
        long oldOffset = (long)r.TargetRva - r.LocationRva - r.InstructionSize;
        long newOffset = oldOffset + GetShiftForRva(r.TargetRva,zones) - GetShiftForRva(r.LocationRva,zones);
        return newOffset < -128 || newOffset > 127;
    }

    private static List<(int Start, int End, bool IsCall)> DecodeRanges(byte[] data, uint rva)
    {
        var result = new List<(int, int, bool)>();
        var decoder = Iced.Intel.Decoder.Create(64, new Iced.Intel.ByteArrayCodeReader(data));
        decoder.IP = rva;
        while(decoder.IP < (ulong)rva + (ulong)data.Length)
        {
            var insn=decoder.Decode(); if(insn.IsInvalid) break;
            result.Add(((int)(insn.IP-rva),(int)(insn.NextIP-rva),insn.Mnemonic==Iced.Intel.Mnemonic.Call));
        }
        return result;
    }

    private (bool IsBoundary, uint SuggestedBefore, uint SuggestedAfter) CheckInstructionBoundary(uint insertionRva)
    {
        var text = _analyzer.GetTextSection();
        if (text == null)
            return (true, 0, 0);

        if(insertionRva == _analyzer.GetEntryPointRva()) return (true,0,0);
        var fn = _analyzer.FunctionContaining(insertionRva);
        uint scanStart = fn is { } f && insertionRva-f.Start<=0x100000 ? f.Start : Math.Max(text.Rva, insertionRva>32?insertionRva-32:0);
        int scanSize = (int)Math.Min(insertionRva-scanStart+32, text.Rva+text.VirtualSize-scanStart);

        var offset = _analyzer.RvaToOffset(scanStart);
        if (offset == null)
            return (true, 0, 0);

        var codeBytes = new byte[scanSize];
        int available = Math.Min(scanSize, (int)(_rawData.Length - offset.Value));
        Array.Copy(_rawData, offset.Value, codeBytes, 0, available);

        var codeReader = new Iced.Intel.ByteArrayCodeReader(codeBytes);
        var decoder = Iced.Intel.Decoder.Create(64, codeReader);
        decoder.IP = scanStart;

        while (decoder.IP < scanStart + (uint)available)
        {
            var insn = decoder.Decode();
            if (insn.IsInvalid)
                break;

            uint insnStart = (uint)insn.IP;
            uint insnEnd = insnStart + (uint)insn.Length - 1;

            if (insnStart < insertionRva && insertionRva <= insnEnd)
            {
                return (false, insnStart, insnEnd + 1);
            }

            if (insnStart >= insertionRva)
                return (true, 0, 0);
        }

        return (true, 0, 0);
    }

    private void AssessFeasibility(ImpactAnalysis analysis, SectionInfo text)
    {
        analysis.IsFeasible = true;

        if (analysis.NeedsSectionExpansion)
        {
            analysis.IsFeasible = false;
            analysis.BlockingReasons.Add(
                $"Section expansion required: need {analysis.InsertionSize} bytes but only " +
                $"{analysis.AvailablePadding} bytes of padding available");
        }

        if (analysis.ShortJumpsNeedingExpansion.Count > 0)
        {
            analysis.IsFeasible = false;
            analysis.BlockingReasons.Add($"{analysis.ShortJumpsNeedingExpansion.Count} short branch(es) would exceed rel8 range. Automatic expansion is not supported; choose fewer bytes or another location.");
        }

        // Check section overflow
        if (analysis.ShiftZones.Count > 0)
        {
            uint textRawEnd = text.RawOffset + text.RawSize;

            foreach (var zone in analysis.ShiftZones)
            {
                var zoneEndOffset = _analyzer.RvaToOffset(zone.EndRva);
                if (zoneEndOffset != null)
                {
                    uint shiftedEndOffset = zoneEndOffset.Value + (uint)zone.ShiftAmount;
                    if (shiftedEndOffset > textRawEnd)
                    {
                        int overflowBytes = (int)(shiftedEndOffset - textRawEnd);
                        analysis.IsFeasible = false;
                        analysis.BlockingReasons.Add(
                            $"Section overflow: shift would write {overflowBytes} bytes past .text section end");
                        break;
                    }
                }
            }
        }
    }

    private static bool IsPaddingByte(byte b) => b == 0x00 || b == 0xCC;
}
