using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

/// <summary>
/// Performs actual in-place byte insertion with full reference fixing.
/// Supports both segmented absorption and simple whole-shift modes.
/// </summary>
public class InPlaceInserter
{
    private readonly PeAnalyzer _analyzer;
    private readonly ImpactAnalyzer _impactAnalyzer;
    private readonly byte[] _rawData;
    private readonly ulong _imageBase;

    public InPlaceInserter(PeAnalyzer analyzer)
    {
        _analyzer = analyzer;
        _impactAnalyzer = new ImpactAnalyzer(analyzer);
        _rawData = analyzer.RawData;
        _imageBase = analyzer.ImageBase;
    }

    /// <summary>
    /// Perform in-place byte insertion using segmented absorption.
    /// </summary>
    /// <param name="insertionRva">RVA where bytes will be inserted</param>
    /// <param name="content">Bytes to insert</param>
    /// <param name="analysis">Impact analysis result</param>
    /// <param name="isNopTestMode">If true, keep entry point at insertion point (start of NOP sled)</param>
    public byte[] Insert(uint insertionRva, byte[] content, ImpactAnalysis analysis, bool isNopTestMode = false)
    {
        if (!analysis.IsFeasible)
            throw new InvalidOperationException($"Insertion not feasible: {string.Join("; ", analysis.BlockingReasons)}");

        if (content.Length != analysis.InsertionSize)
            throw new ArgumentException($"Content size {content.Length} doesn't match analysis size {analysis.InsertionSize}");

        var peData = new byte[_rawData.Length];
        Array.Copy(_rawData, peData, _rawData.Length);

        var text = _analyzer.GetTextSection()!;

        // Step 1: Perform byte shifting
        if (analysis.ShiftZones.Count > 0)
        {
            if (analysis.UseSegmentedAbsorption)
                Console.WriteLine($"  Using SEGMENTED ABSORPTION with {analysis.ShiftZones.Count} zone(s)");
            else
                Console.WriteLine($"  Using SIMPLE WHOLE-SHIFT (single zone)");

            PerformSegmentedShift(peData, content, analysis.ShiftZones);
        }
        else
        {
            // Fallback (should not happen)
            var insertionOffset = _analyzer.RvaToOffset(insertionRva);
            var affectedEndOffset = _analyzer.RvaToOffset(analysis.AffectedRangeEnd);

            if (insertionOffset != null && affectedEndOffset != null)
            {
                int bytesToShift = (int)(affectedEndOffset.Value - insertionOffset.Value);
                Console.WriteLine($"  Simple shift (fallback): {bytesToShift} bytes by {content.Length}");

                var shiftedBytes = new byte[bytesToShift];
                Array.Copy(peData, insertionOffset.Value, shiftedBytes, 0, bytesToShift);
                Array.Copy(content, 0, peData, insertionOffset.Value, content.Length);
                Array.Copy(shiftedBytes, 0, peData, insertionOffset.Value + content.Length, bytesToShift);
            }
        }

        // Step 2: Fix relative code references
        Console.WriteLine($"  Fixing {analysis.RelativeRefs.Count} relative code references...");
        int fixesApplied = 0;
        foreach (var r in analysis.RelativeRefs)
        {
            if (FixRelativeReference(peData, r, analysis.ShiftZones, text))
                fixesApplied++;
        }
        Console.WriteLine($"    Applied {fixesApplied} relative reference fixes");

        // Step 3: Fix RIP-relative references
        Console.WriteLine($"  Fixing {analysis.RipRelativeRefs.Count} RIP-relative references...");
        fixesApplied = 0;
        foreach (var r in analysis.RipRelativeRefs)
        {
            if (FixRipRelativeReference(peData, r, analysis.ShiftZones, text))
                fixesApplied++;
        }
        Console.WriteLine($"    Applied {fixesApplied} RIP-relative reference fixes");

        // Step 4: Fix absolute references (relocations)
        Console.WriteLine($"  Fixing {analysis.AbsoluteRefs.Count} absolute references...");
        fixesApplied = 0;
        foreach (var r in analysis.AbsoluteRefs)
        {
            if (FixAbsoluteReference(peData, r, analysis.ShiftZones, text))
                fixesApplied++;
        }
        Console.WriteLine($"    Applied {fixesApplied} absolute reference fixes");

        // Step 5: Fix metadata references
        Console.WriteLine($"  Fixing {analysis.MetadataRefs.Count} metadata references...");
        fixesApplied = 0;
        foreach (var r in analysis.MetadataRefs)
        {
            if (FixMetadataReference(peData, r, analysis.ShiftZones, text))
                fixesApplied++;
        }
        Console.WriteLine($"    Applied {fixesApplied} metadata reference fixes");

        // Step 6: Fix CFG references
        if (analysis.CfgRefs.Count > 0)
        {
            Console.WriteLine($"  Fixing {analysis.CfgRefs.Count} CFG references...");
            fixesApplied = 0;
            foreach (var r in analysis.CfgRefs)
            {
                if (FixCfgReference(peData, r, analysis.ShiftZones, text))
                    fixesApplied++;
            }
            Console.WriteLine($"    Applied {fixesApplied} CFG reference fixes");
        }

        // Step 7: Fix jump table references
        if (analysis.JumpTableRefs.Count > 0)
        {
            Console.WriteLine($"  Fixing {analysis.JumpTableRefs.Count} jump table references...");
            fixesApplied = 0;
            foreach (var r in analysis.JumpTableRefs)
            {
                if (FixJumpTableReference(peData, r, analysis.ShiftZones, text))
                    fixesApplied++;
            }
            Console.WriteLine($"    Applied {fixesApplied} jump table reference fixes");
        }

        Console.WriteLine($"  All references fixed!");

        // Step 8: Disable CFG if needed
        DisableCfgIfNeeded(peData);

        // Step 9: Update Entry Point if needed
        // In NOP test mode, keep entry point at insertion point (start of NOP sled)
        // so NOPs execute first, then fall through to shifted original code
        if (!isNopTestMode)
        {
            UpdateEntryPointIfNeeded(peData, analysis.ShiftZones, text);
        }
        else
        {
            Console.WriteLine($"  [EP] Entry point remains at NOP sled start: 0x{insertionRva:X}");
        }

        // Step 10: Update Data Directories if needed
        UpdateDataDirectoriesIfNeeded(peData, analysis.ShiftZones, text);

        return peData;
    }

    private void PerformSegmentedShift(byte[] peData, byte[] content, List<ShiftZone> shiftZones)
    {
        // Process zones in reverse order
        for (int i = shiftZones.Count - 1; i >= 0; i--)
        {
            var zone = shiftZones[i];
            var zoneStartOffset = _analyzer.RvaToOffset(zone.StartRva);
            var zoneEndOffset = _analyzer.RvaToOffset(zone.EndRva);

            if (zoneStartOffset == null || zoneEndOffset == null)
                continue;

            int zoneSize = (int)(zoneEndOffset.Value - zoneStartOffset.Value);
            var zoneBytes = new byte[zoneSize];
            Array.Copy(peData, zoneStartOffset.Value, zoneBytes, 0, zoneSize);

            int destOffset = (int)(zoneStartOffset.Value + zone.ShiftAmount);
            Array.Copy(zoneBytes, 0, peData, destOffset, zoneSize);

            Console.WriteLine($"    Zone 0x{zone.StartRva:X}-0x{zone.EndRva:X}: shifted {zoneSize} bytes by {zone.ShiftAmount}");
        }

        // Write new content at insertion point
        if (shiftZones.Count > 0)
        {
            var insertionOffset = _analyzer.RvaToOffset(shiftZones[0].StartRva);
            if (insertionOffset != null)
            {
                Array.Copy(content, 0, peData, insertionOffset.Value, content.Length);
                Console.WriteLine($"    Inserted {content.Length} bytes at offset 0x{insertionOffset.Value:X}");
            }
        }
    }

    private int GetShiftForRva(uint rva, List<ShiftZone> shiftZones, SectionInfo text)
    {
        return _impactAnalyzer.GetShiftForRva(rva, shiftZones, text);
    }

    private bool FixRelativeReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int locShift = GetShiftForRva(r.LocationRva, shiftZones, text);
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        if (locShift == targetShift)
            return false;

        int delta = targetShift - locShift;

        var refLocation = _analyzer.RvaToOffset(r.LocationRva);
        if (refLocation == null)
            return false;

        uint refOffset = refLocation.Value + (uint)locShift + (uint)r.RefOffset;

        if (r.RefSize == 1)
        {
            sbyte currentOffset = (sbyte)peData[refOffset];
            int newOffset = currentOffset + delta;
            if (newOffset < -128 || newOffset > 127)
            {
                Console.WriteLine($"    WARNING: Short jump at 0x{r.LocationRva:X} would overflow");
                return false;
            }
            peData[refOffset] = (byte)(sbyte)newOffset;
        }
        else if (r.RefSize == 4)
        {
            int currentOffset = BitConverter.ToInt32(peData, (int)refOffset);
            int newOffset = currentOffset + delta;
            var bytes = BitConverter.GetBytes(newOffset);
            Array.Copy(bytes, 0, peData, refOffset, 4);
        }
        else
        {
            return false;
        }

        return true;
    }

    private bool FixRipRelativeReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int locShift = GetShiftForRva(r.LocationRva, shiftZones, text);
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        if (locShift == targetShift)
            return false;

        int delta = targetShift - locShift;

        var refLocation = _analyzer.RvaToOffset(r.LocationRva);
        if (refLocation == null)
            return false;

        uint refOffset = refLocation.Value + (uint)locShift + (uint)r.RefOffset;

        int currentDisp = BitConverter.ToInt32(peData, (int)refOffset);
        int newDisp = currentDisp + delta;
        var bytes = BitConverter.GetBytes(newDisp);
        Array.Copy(bytes, 0, peData, refOffset, 4);

        return true;
    }

    private bool FixAbsoluteReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        if (targetShift == 0)
            return false;

        var refOffset = _analyzer.RvaToOffset(r.LocationRva);
        if (refOffset == null)
            return false;

        if (r.RefSize == 8)
        {
            ulong currentVa = BitConverter.ToUInt64(peData, (int)refOffset.Value);
            ulong newVa = currentVa + (ulong)targetShift;
            var bytes = BitConverter.GetBytes(newVa);
            Array.Copy(bytes, 0, peData, refOffset.Value, 8);
        }
        else if (r.RefSize == 4)
        {
            uint currentVa = BitConverter.ToUInt32(peData, (int)refOffset.Value);
            uint newVa = currentVa + (uint)targetShift;
            var bytes = BitConverter.GetBytes(newVa);
            Array.Copy(bytes, 0, peData, refOffset.Value, 4);
        }
        else
        {
            return false;
        }

        return true;
    }

    private bool FixMetadataReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        if (targetShift == 0)
            return false;

        var refOffset = _analyzer.RvaToOffset(r.LocationRva);
        if (refOffset == null)
            return false;

        if (r.RefSize == 4)
        {
            uint currentRva = BitConverter.ToUInt32(peData, (int)refOffset.Value);
            uint newRva = currentRva + (uint)targetShift;
            var bytes = BitConverter.GetBytes(newRva);
            Array.Copy(bytes, 0, peData, refOffset.Value, 4);
        }
        else if (r.RefSize == 8)
        {
            ulong currentVa = BitConverter.ToUInt64(peData, (int)refOffset.Value);
            ulong newVa = currentVa + (ulong)targetShift;
            var bytes = BitConverter.GetBytes(newVa);
            Array.Copy(bytes, 0, peData, refOffset.Value, 8);
        }
        else
        {
            return false;
        }

        return true;
    }

    private bool FixCfgReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);

        if (targetShift == 0)
            return false;

        var refOffset = _analyzer.RvaToOffset(r.LocationRva);
        if (refOffset == null)
            return false;

        uint currentRva = BitConverter.ToUInt32(peData, (int)refOffset.Value);
        uint newRva = currentRva + (uint)targetShift;
        var bytes = BitConverter.GetBytes(newRva);
        Array.Copy(bytes, 0, peData, refOffset.Value, 4);

        return true;
    }

    private bool FixJumpTableReference(byte[] peData, Reference r, List<ShiftZone> shiftZones, SectionInfo text)
    {
        int targetShift = GetShiftForRva(r.TargetRva, shiftZones, text);
        int locationShift = GetShiftForRva(r.LocationRva, shiftZones, text);

        // Handle DISP32_TEXT_PTR specially
        if (r.RefType == RefType.Disp32TextPtr)
        {
            if (targetShift == 0)
                return false;

            var dispRefOffset = _analyzer.RvaToOffset(r.LocationRva);
            if (dispRefOffset == null)
                return false;

            uint adjustedOffset = dispRefOffset.Value + (uint)locationShift + (uint)r.RefOffset;

            uint currentDisp = BitConverter.ToUInt32(peData, (int)adjustedOffset);
            uint newDisp = currentDisp + (uint)targetShift;
            var bytes = BitConverter.GetBytes(newDisp);
            Array.Copy(bytes, 0, peData, adjustedOffset, 4);

            return true;
        }

        if (targetShift == 0)
            return false;

        var refOffsetBase = _analyzer.RvaToOffset(r.LocationRva);
        if (refOffsetBase == null)
            return false;

        uint refOffset = refOffsetBase.Value;
        if (locationShift > 0)
            refOffset += (uint)locationShift;

        if (r.RefSize == 8 || r.RefType == RefType.VaPtr64)
        {
            ulong currentVa = BitConverter.ToUInt64(peData, (int)refOffset);
            ulong newVa = currentVa + (ulong)targetShift;
            var bytes = BitConverter.GetBytes(newVa);
            Array.Copy(bytes, 0, peData, refOffset, 8);
        }
        else
        {
            uint currentRva = BitConverter.ToUInt32(peData, (int)refOffset);
            uint newRva = currentRva + (uint)targetShift;
            var bytes = BitConverter.GetBytes(newRva);
            Array.Copy(bytes, 0, peData, refOffset, 4);
        }

        return true;
    }

    private void DisableCfgIfNeeded(byte[] peData)
    {
        var loadConfigDir = _analyzer.PeFile.OptionalHeader.GetDataDirectory(
            AsmResolver.PE.File.Headers.DataDirectoryIndex.LoadConfigDirectory);

        if (loadConfigDir.VirtualAddress == 0)
            return;

        var loadConfigOffset = _analyzer.RvaToOffset(loadConfigDir.VirtualAddress);
        if (loadConfigOffset == null)
            return;

        uint configSize = BitConverter.ToUInt32(peData, (int)loadConfigOffset.Value);
        if (configSize < 0x94)
            return;

        // GuardFlags at offset 0x90 for x64
        uint guardFlagsOffset = loadConfigOffset.Value + 0x90;
        if (guardFlagsOffset + 4 > peData.Length)
            return;

        uint currentFlags = BitConverter.ToUInt32(peData, (int)guardFlagsOffset);
        const uint CF_INSTRUMENTED = 0x100;

        if ((currentFlags & CF_INSTRUMENTED) != 0)
        {
            uint newFlags = currentFlags & ~CF_INSTRUMENTED;
            var bytes = BitConverter.GetBytes(newFlags);
            Array.Copy(bytes, 0, peData, guardFlagsOffset, 4);
            Console.WriteLine($"  [CFG] Cleared CF_INSTRUMENTED flag (0x{currentFlags:X} -> 0x{newFlags:X})");
        }

        // Also clear DllCharacteristics GUARD_CF flag
        uint peSignatureOffset = BitConverter.ToUInt32(peData, 0x3C);
        uint optionalHeaderOffset = peSignatureOffset + 4 + 20;
        uint dllCharsOffset = optionalHeaderOffset + 0x46;

        if (dllCharsOffset + 2 <= peData.Length)
        {
            ushort currentDllChars = BitConverter.ToUInt16(peData, (int)dllCharsOffset);
            const ushort IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000;

            if ((currentDllChars & IMAGE_DLLCHARACTERISTICS_GUARD_CF) != 0)
            {
                ushort newDllChars = (ushort)(currentDllChars & ~IMAGE_DLLCHARACTERISTICS_GUARD_CF);
                var bytes = BitConverter.GetBytes(newDllChars);
                Array.Copy(bytes, 0, peData, dllCharsOffset, 2);
                Console.WriteLine($"  [CFG] Cleared GUARD_CF in DllCharacteristics (0x{currentDllChars:X} -> 0x{newDllChars:X})");
            }
        }
    }

    private void UpdateEntryPointIfNeeded(byte[] peData, List<ShiftZone> shiftZones, SectionInfo text)
    {
        uint entryPoint = _analyzer.GetEntryPointRva();
        int epShift = GetShiftForRva(entryPoint, shiftZones, text);

        if (epShift == 0)
            return;

        uint newEntryPoint = entryPoint + (uint)epShift;

        // Find entry point offset in PE header
        uint peSignatureOffset = BitConverter.ToUInt32(peData, 0x3C);
        uint optionalHeaderOffset = peSignatureOffset + 4 + 20;
        uint entryPointOffset = optionalHeaderOffset + 0x10;

        var bytes = BitConverter.GetBytes(newEntryPoint);
        Array.Copy(bytes, 0, peData, entryPointOffset, 4);

        Console.WriteLine($"  [EP] Updated Entry Point: 0x{entryPoint:X} -> 0x{newEntryPoint:X}");
    }

    private void UpdateDataDirectoriesIfNeeded(byte[] peData, List<ShiftZone> shiftZones, SectionInfo text)
    {
        uint peSignatureOffset = BitConverter.ToUInt32(peData, 0x3C);
        uint optionalHeaderOffset = peSignatureOffset + 4 + 20;

        // For PE32+, data directories start at 0x70 from optional header
        bool isPE32Plus = BitConverter.ToUInt16(peData, (int)optionalHeaderOffset) == 0x20b;
        uint dataDirOffset = isPE32Plus
            ? optionalHeaderOffset + 0x70
            : optionalHeaderOffset + 0x60;

        var directoriesToCheck = new (int Index, string Name)[]
        {
            (0, "Export"),
            (1, "Import"),
            (6, "Debug"),
            (9, "TLS"),
            (11, "BoundImport"),
            (12, "IAT"),
            (13, "DelayImport")
        };

        var updates = new List<(string Name, uint OldRva, uint NewRva)>();

        foreach (var (dirIndex, dirName) in directoriesToCheck)
        {
            uint dirEntryOffset = dataDirOffset + (uint)(dirIndex * 8);
            if (dirEntryOffset + 4 > peData.Length)
                continue;

            uint currentRva = BitConverter.ToUInt32(peData, (int)dirEntryOffset);
            if (currentRva == 0)
                continue;

            int shift = GetShiftForRva(currentRva, shiftZones, text);
            if (shift != 0)
            {
                uint newRva = currentRva + (uint)shift;
                var bytes = BitConverter.GetBytes(newRva);
                Array.Copy(bytes, 0, peData, dirEntryOffset, 4);
                updates.Add((dirName, currentRva, newRva));
            }
        }

        if (updates.Count > 0)
        {
            Console.WriteLine($"  [DataDir] Updated {updates.Count} Data Directory pointer(s):");
            foreach (var (name, oldRva, newRva) in updates)
                Console.WriteLine($"    {name}: 0x{oldRva:X} -> 0x{newRva:X}");
        }
    }
}
