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
    public ImpactAnalysis Analyze(uint insertionRva, int insertionSize, bool debug = false)
    {
        var text = _analyzer.GetTextSection();
        if (text == null)
            throw new InvalidOperationException("Cannot find text section");

        uint textStart = text.Rva;
        uint textEnd = textStart + text.VirtualSize;

        if (insertionRva < textStart || insertionRva >= textEnd)
            throw new ArgumentException($"Insertion RVA 0x{insertionRva:X} not in text section");

        // Check instruction boundary
        var boundaryCheck = CheckInstructionBoundary(insertionRva);
        if (!boundaryCheck.IsBoundary)
        {
            throw new InvalidOperationException(
                $"Insertion point 0x{insertionRva:X} is in the middle of an instruction! " +
                $"Suggested: 0x{boundaryCheck.SuggestedBefore:X} or 0x{boundaryCheck.SuggestedAfter:X}");
        }

        // Calculate affected range and strategy
        var (affectedEndRva, totalPadding, paddingRegions, shiftZones, useSegmented) =
            FindAffectedRangeEnd(insertionRva, insertionSize, text);

        int trailingPadding = FindTrailingPadding(text);
        bool needsExpansion = insertionSize > totalPadding;

        // Collect code references - scan entire .text section but filter to only keep
        // references where instruction OR target is at/after insertion point.
        // This dramatically reduces memory usage for large executables while maintaining correctness.
        var codeRefs = _disassembler.CollectCodeReferences(filterInsertionRva: insertionRva);
        var (cfgRefs, cfgInfo) = _analyzer.CollectCfgReferences();
        var pdataRefs = _analyzer.CollectPdataReferences();
        var unwindRefs = _analyzer.CollectUnwindHandlerReferences();
        var exportRefs = _analyzer.CollectExportReferences();
        var tlsRefs = _analyzer.CollectTlsReferences();
        var relocRefs = _analyzer.CollectRelocationReferences();
        var jumpTableRefs = _disassembler.CollectJumpTableReferences(filterInsertionRva: insertionRva);
        var funcPtrRefs = _disassembler.CollectFunctionPointerReferences(filterInsertionRva: insertionRva);
        var vaPtrRefs = _disassembler.CollectVaPointerReferences();
        var disp32Refs = _disassembler.CollectDisp32TextReferences();

        if (debug)
        {
            Console.WriteLine($"[DEBUG] Total code references: {codeRefs.Count}");
            Console.WriteLine($"[DEBUG] Shift zones: {shiftZones.Count}");
            foreach (var zone in shiftZones)
                Console.WriteLine($"  Zone: 0x{zone.StartRva:X} - 0x{zone.EndRva:X}, shift={zone.ShiftAmount}");
        }

        // Create analysis result
        var analysis = new ImpactAnalysis
        {
            InsertionRva = insertionRva,
            InsertionSize = insertionSize,
            AffectedRangeStart = insertionRva,
            AffectedRangeEnd = affectedEndRva,
            AvailablePadding = totalPadding,
            NeedsSectionExpansion = needsExpansion,
            PaddingRegions = paddingRegions,
            TrailingPadding = trailingPadding,
            ShiftZones = shiftZones,
            UseSegmentedAbsorption = useSegmented,
            CfgInfo = cfgInfo
        };

        // Categorize references
        var tlsCallbackLocations = new HashSet<uint>();
        foreach (var r in tlsRefs)
            tlsCallbackLocations.Add(r.LocationRva);

        foreach (var r in codeRefs)
        {
            if (r.RefType == RefType.RipRelative)
            {
                if (ReferenceNeedsFixing(r, shiftZones))
                    analysis.RipRelativeRefs.Add(r);
            }
            else if (r.RefType == RefType.RelShortJmp || r.RefType == RefType.RelShortJcc)
            {
                if (ReferenceNeedsFixing(r, shiftZones))
                {
                    int maxShift = shiftZones.Count > 0 ? shiftZones[0].ShiftAmount : insertionSize;
                    if (ShortJumpWillOverflow(r, insertionRva, maxShift))
                    {
                        analysis.ShortJumpsNeedingExpansion.Add(r);
                    }
                    else
                    {
                        analysis.RelativeRefs.Add(r);
                    }
                }
            }
            else
            {
                if (ReferenceNeedsFixing(r, shiftZones))
                    analysis.RelativeRefs.Add(r);
            }
        }

        // Absolute references (skip TLS to avoid double-fixing)
        foreach (var r in relocRefs)
        {
            if (tlsCallbackLocations.Contains(r.LocationRva))
                continue;
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.AbsoluteRefs.Add(r);
        }

        // Metadata references
        foreach (var r in pdataRefs)
        {
            // PDATA_END at exactly insertion point should not shift
            if (r.RefType == RefType.PdataEnd && r.TargetRva == insertionRva)
                continue;
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.MetadataRefs.Add(r);
        }

        foreach (var r in unwindRefs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.MetadataRefs.Add(r);
        }

        foreach (var r in exportRefs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.MetadataRefs.Add(r);
        }

        foreach (var r in tlsRefs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.MetadataRefs.Add(r);
        }

        // Jump table and pointer references
        var jumpTableLocations = new HashSet<uint>();
        foreach (var r in jumpTableRefs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
            {
                analysis.JumpTableRefs.Add(r);
                jumpTableLocations.Add(r.LocationRva);
            }
        }

        foreach (var r in funcPtrRefs)
        {
            if (jumpTableLocations.Contains(r.LocationRva))
                continue;
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
            {
                analysis.JumpTableRefs.Add(r);
                jumpTableLocations.Add(r.LocationRva);
            }
        }

        foreach (var r in vaPtrRefs)
        {
            if (jumpTableLocations.Contains(r.LocationRva))
                continue;
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.JumpTableRefs.Add(r);
        }

        foreach (var r in disp32Refs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.JumpTableRefs.Add(r);
        }

        // CFG references
        foreach (var r in cfgRefs)
        {
            if (GetShiftForRva(r.TargetRva, shiftZones, text) > 0)
                analysis.CfgRefs.Add(r);
        }

        // Assess feasibility
        AssessFeasibility(analysis, text);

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
        var paddingRegions = FindSafePaddingRegions(sectionData, insertionOffset, textStart, excludedRegions);

        // Add section tail padding
        int sectionTailPadding = (int)(rawSize - virtualSize);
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

        bool useSegmented = internalPadding >= insertionSize;

        if (useSegmented)
        {
            // Build shift zones
            var shiftZones = new List<ShiftZone>();
            int remaining = insertionSize;
            var absorptions = new List<(uint Rva, int Size, int Absorbed)>();

            var regionsToUse = sectionTailPadding > 0
                ? paddingRegions.Take(paddingRegions.Count - 1).ToList()
                : paddingRegions;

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
                                                               uint textStartRva, List<(uint Rva, int Size)> excludedRegions)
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

        int maxScanSize = Math.Min(sectionData.Length - startOffset, 1024 * 1024);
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
                else if (paddingSize >= 4 && paddingBytes.All(pb => pb == 0x00))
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

    private bool ShortJumpWillOverflow(Reference r, uint insertionRva, int maxShift)
    {
        uint loc = r.LocationRva;
        uint target = r.TargetRva;
        uint insnEnd = loc + (uint)r.InstructionSize;

        int currentOffset = (int)(target - insnEnd);
        bool locMoves = loc >= insertionRva;
        bool targetMoves = target >= insertionRva;

        if (locMoves == targetMoves)
            return false;

        int newOffset = locMoves ? currentOffset - maxShift : currentOffset + maxShift;
        return newOffset < -128 || newOffset > 127;
    }

    private (bool IsBoundary, uint SuggestedBefore, uint SuggestedAfter) CheckInstructionBoundary(uint insertionRva)
    {
        var text = _analyzer.GetTextSection();
        if (text == null)
            return (true, 0, 0);

        uint scanStart = insertionRva > 32 ? insertionRva - 32 : text.Rva;
        int scanSize = 64;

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
            int chainExtra = analysis.ShortJumpsNeedingExpansion.Count * 4;
            int totalNeeded = analysis.InsertionSize + chainExtra;
            if (totalNeeded > analysis.AvailablePadding)
            {
                analysis.IsFeasible = false;
                analysis.BlockingReasons.Add(
                    $"Chain reaction: {analysis.ShortJumpsNeedingExpansion.Count} short jump(s) would overflow, " +
                    $"requiring {chainExtra} extra bytes (total {totalNeeded} > available {analysis.AvailablePadding})");
            }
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
