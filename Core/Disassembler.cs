using Iced.Intel;
using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

/// <summary>
/// Disassembler using Iced for x86-64 code analysis.
/// Implements gap-jumping and recursive disassembly strategies.
/// </summary>
public class IcedDisassembler
{
    private readonly PeAnalyzer _analyzer;
    private readonly byte[] _rawData;

    public IcedDisassembler(PeAnalyzer analyzer)
    {
        _analyzer = analyzer;
        _rawData = analyzer.RawData;
    }

    /// <summary>
    /// Collect all code references (call/jmp/jcc/RIP-relative) from .text section.
    /// Uses gap-jumping to handle data embedded in code.
    /// </summary>
    /// <param name="scanStart">Optional start RVA for scanning</param>
    /// <param name="scanEnd">Optional end RVA for scanning</param>
    /// <param name="filterInsertionRva">If set, only keep refs where instruction OR target >= this value</param>
    public List<Reference> CollectCodeReferences(uint? scanStart = null, uint? scanEnd = null, uint? filterInsertionRva = null)
    {
        var references = new List<Reference>();
        var text = _analyzer.GetTextSection();
        if (text == null)
            return references;

        uint textRva = text.Rva;
        uint textEnd = textRva + text.VirtualSize;

        // Determine scan range
        uint start = scanStart ?? textRva;
        uint end = scanEnd ?? textEnd;
        start = Math.Max(start, textRva);
        end = Math.Min(end, textEnd);

        if (start >= end)
            return references;

        int scanSize = (int)(end - start);
        var textOffset = _analyzer.RvaToOffset(start);
        if (textOffset == null)
            return references;

        byte[] codeBytes;
        try
        {
            codeBytes = new byte[scanSize];
            Array.Copy(_rawData, textOffset.Value, codeBytes, 0, Math.Min(scanSize, _rawData.Length - (int)textOffset.Value));
        }
        catch
        {
            return references;
        }

        // Gap-jumping disassembly
        int currentOffset = 0;
        const int maxGapSkip = 256;

        while (currentOffset < codeBytes.Length)
        {
            ulong chunkRva = start + (uint)currentOffset;
            var codeReader = new ByteArrayCodeReader(codeBytes, currentOffset, codeBytes.Length - currentOffset);
            var decoder = Decoder.Create(64, codeReader);
            decoder.IP = chunkRva;

            bool madeProgress = false;
            int lastInsnEnd = currentOffset;

            while (decoder.IP < end)
            {
                var insn = decoder.Decode();
                if (insn.IsInvalid)
                    break;

                madeProgress = true;
                lastInsnEnd = (int)(insn.IP - start) + insn.Length;

                // Collect references from this instruction
                var refs = AnalyzeInstruction(insn, textRva, textEnd);

                // Apply filter if specified - only keep refs that could need fixing
                if (filterInsertionRva.HasValue)
                {
                    uint filterRva = filterInsertionRva.Value;
                    foreach (var r in refs)
                    {
                        // Keep if instruction or target is at/after insertion point
                        if (r.LocationRva >= filterRva || r.TargetRva >= filterRva)
                            references.Add(r);
                    }
                }
                else
                {
                    references.AddRange(refs);
                }
            }

            if (madeProgress)
            {
                currentOffset = lastInsnEnd;
            }
            else
            {
                currentOffset++;
            }

            // Skip padding bytes
            while (currentOffset < codeBytes.Length &&
                   (codeBytes[currentOffset] == 0x00 || codeBytes[currentOffset] == 0xCC))
            {
                currentOffset++;
            }

            // Try to find code if disassembly failed
            if (currentOffset < codeBytes.Length && !madeProgress)
            {
                bool foundCode = false;
                int searchLimit = Math.Min(currentOffset + maxGapSkip, codeBytes.Length);

                for (int probe = currentOffset; probe < searchLimit; probe++)
                {
                    byte b = codeBytes[probe];
                    // Common x64 function prologue bytes
                    if (b == 0x48 || b == 0x4C || b == 0x55 || b == 0x56 ||
                        b == 0x57 || b == 0x53 || b == 0x41 || b == 0x40 ||
                        (b >= 0x50 && b <= 0x5F))
                    {
                        currentOffset = probe;
                        foundCode = true;
                        break;
                    }
                    if (b == 0x00 || b == 0xCC || b == 0x90)
                        continue;
                    break;
                }

                if (!foundCode)
                {
                    currentOffset = ((currentOffset + 15) / 16) * 16;
                }
            }
        }

        return references;
    }

    /// <summary>
    /// Analyze a single instruction for references.
    /// </summary>
    private List<Reference> AnalyzeInstruction(Instruction insn, uint textStart, uint textEnd)
    {
        var refs = new List<Reference>();
        uint insnRva = (uint)insn.IP;

        // CALL rel32: E8 xx xx xx xx
        if (insn.Mnemonic == Mnemonic.Call && insn.Op0Kind == OpKind.NearBranch64)
        {
            uint targetRva = (uint)insn.NearBranch64;
            if (insn.Length == 5 && _rawData.Length > 0)
            {
                refs.Add(new Reference(
                    RefType.RelCall,
                    insnRva,
                    targetRva,
                    insn.Length,
                    1,
                    4
                ));
            }
        }
        // JMP instructions - use instruction length for reliable detection
        else if (insn.Mnemonic == Mnemonic.Jmp && insn.Op0Kind == OpKind.NearBranch64)
        {
            uint targetRva = (uint)insn.NearBranch64;

            // Near JMP (E9 rel32): 5 bytes
            if (insn.Length == 5)
            {
                refs.Add(new Reference(
                    RefType.RelJmp,
                    insnRva,
                    targetRva,
                    insn.Length,
                    1,  // ref_offset: displacement starts at byte 1
                    4   // ref_size: 4 byte displacement
                ));
            }
            // Short JMP (EB rel8): 2 bytes
            else if (insn.Length == 2)
            {
                refs.Add(new Reference(
                    RefType.RelShortJmp,
                    insnRva,
                    targetRva,
                    insn.Length,
                    1,  // ref_offset: displacement starts at byte 1
                    1   // ref_size: 1 byte displacement
                ));
            }
        }
        // Conditional jumps
        else if (IsConditionalJump(insn.Mnemonic) && insn.Op0Kind == OpKind.NearBranch64)
        {
            uint targetRva = (uint)insn.NearBranch64;

            // Use instruction length to differentiate short vs near
            // Short conditional: 2 bytes (7x rel8)
            // Near conditional: 6 bytes (0F 8x rel32)
            if (insn.Length == 2)
            {
                refs.Add(new Reference(
                    RefType.RelShortJcc,
                    insnRva,
                    targetRva,
                    insn.Length,
                    1,  // ref_offset: displacement starts at byte 1
                    1   // ref_size: 1 byte displacement
                ));
            }
            else if (insn.Length == 6)
            {
                refs.Add(new Reference(
                    RefType.RelJcc,
                    insnRva,
                    targetRva,
                    insn.Length,
                    2,  // ref_offset: displacement starts at byte 2 (after 0F 8x)
                    4   // ref_size: 4 byte displacement
                ));
            }
        }

        // RIP-relative memory operands - use Iced's dedicated property
        if (insn.IsIPRelativeMemoryOperand)
        {
            // RIP-relative: target = instruction_end + displacement
            // Iced provides IPRelativeMemoryAddress which is the absolute target
            // We need to convert back to RVA and find the displacement offset
            ulong targetAddr = insn.IPRelativeMemoryAddress;
            uint targetRva = (uint)targetAddr;  // In our context, IP is already RVA

            int dispOffset = GetRipRelativeDisplacementOffset(insn);

            if (dispOffset >= 0)
            {
                refs.Add(new Reference(
                    RefType.RipRelative,
                    insnRva,
                    targetRva,
                    insn.Length,
                    dispOffset,
                    4  // Always disp32 in x64 RIP-relative
                ));
            }
        }

        return refs;
    }

    /// <summary>
    /// Collect DISP32_TEXT_PTR references - non-RIP memory operands pointing to .text.
    /// Uses gap-jumping disassembly.
    /// </summary>
    public List<Reference> CollectDisp32TextReferences()
    {
        var references = new List<Reference>();
        var text = _analyzer.GetTextSection();
        if (text == null)
            return references;

        uint textStart = text.Rva;
        uint textEnd = textStart + text.VirtualSize;
        var textOffset = _analyzer.RvaToOffset(textStart);
        if (textOffset == null)
            return references;

        int textSize = (int)Math.Min(text.RawSize, _rawData.Length - textOffset.Value);
        var textData = new byte[textSize];
        Array.Copy(_rawData, textOffset.Value, textData, 0, textSize);

        var processedInsns = new HashSet<uint>();
        int currentOffset = 0;
        const int maxGapSkip = 256;

        while (currentOffset < textData.Length)
        {
            ulong chunkRva = textStart + (uint)currentOffset;
            var codeReader = new ByteArrayCodeReader(textData, currentOffset, textData.Length - currentOffset);
            var decoder = Decoder.Create(64, codeReader);
            decoder.IP = chunkRva;

            bool madeProgress = false;
            int lastInsnEnd = currentOffset;

            while (decoder.IP < textEnd)
            {
                var insn = decoder.Decode();
                if (insn.IsInvalid)
                    break;

                madeProgress = true;
                lastInsnEnd = (int)(insn.IP - textStart) + insn.Length;
                uint insnRva = (uint)insn.IP;

                // Check memory operands
                for (int opIdx = 0; opIdx < insn.OpCount; opIdx++)
                {
                    if (insn.GetOpKind(opIdx) == OpKind.Memory)
                    {
                        // Skip RIP-relative (handled separately)
                        if (insn.MemoryBase == Register.RIP)
                            continue;

                        long disp = (long)insn.MemoryDisplacement64;
                        if (disp < 0)
                            disp = (long)(insn.MemoryDisplacement64 & 0xFFFFFFFF);

                        uint dispUnsigned = (uint)disp;

                        // Check if displacement points to .text
                        if (dispUnsigned >= textStart && dispUnsigned < textEnd)
                        {
                            int dispOffset = GetDisplacementOffset(insn);
                            if (dispOffset > 0 && !processedInsns.Contains(insnRva))
                            {
                                processedInsns.Add(insnRva);
                                references.Add(new Reference(
                                    RefType.Disp32TextPtr,
                                    insnRva,
                                    dispUnsigned,
                                    insn.Length,
                                    dispOffset,
                                    4
                                ));
                            }
                        }
                    }
                }
            }

            if (madeProgress)
                currentOffset = lastInsnEnd;
            else
                currentOffset++;

            // Skip padding
            while (currentOffset < textData.Length &&
                   (textData[currentOffset] == 0x00 || textData[currentOffset] == 0xCC))
                currentOffset++;

            // Find next code
            if (currentOffset < textData.Length && !madeProgress)
            {
                bool foundCode = false;
                int searchLimit = Math.Min(currentOffset + maxGapSkip, textData.Length);

                for (int probe = currentOffset; probe < searchLimit; probe++)
                {
                    byte b = textData[probe];
                    // REX prefixes (0x40-0x4F), common push/pop (0x50-0x5F)
                    if ((b >= 0x40 && b <= 0x5F))
                    {
                        currentOffset = probe;
                        foundCode = true;
                        break;
                    }
                    if (b == 0x00 || b == 0xCC || b == 0x90)
                        continue;
                    break;
                }

                if (!foundCode)
                    currentOffset = ((currentOffset + 15) / 16) * 16;
            }
        }

        return references;
    }

    /// <summary>
    /// Collect jump table references from data sections and inline .text.
    /// Uses range checks instead of HashSets for memory efficiency.
    /// </summary>
    /// <param name="filterInsertionRva">If set, only keep refs where target >= this value</param>
    public List<Reference> CollectJumpTableReferences(uint? filterInsertionRva = null)
    {
        var references = new List<Reference>();
        var text = _analyzer.GetTextSection();
        if (text == null)
            return references;

        uint textStart = text.Rva;
        uint textEnd = textStart + text.VirtualSize;

        var jumpTableRvas = new HashSet<uint>();
        var processedEntryRvas = new HashSet<uint>();

        // Get exclusion regions as ranges (memory efficient)
        var unwindRegions = _analyzer.GetUnwindInfoRegions();

        // Get CFG range for exclusion
        var (_, cfgInfo) = _analyzer.CollectCfgReferences();
        uint cfgStart = 0, cfgEnd = 0;
        if (cfgInfo.FunctionTableRva != 0 && cfgInfo.FunctionCount > 0)
        {
            int cfgEntrySize = 4;
            if ((cfgInfo.GuardFlags & 0x10000000) != 0)
                cfgEntrySize += (int)((cfgInfo.GuardFlags >> 28) & 0xF);
            cfgStart = cfgInfo.FunctionTableRva;
            cfgEnd = cfgStart + (uint)(cfgInfo.FunctionCount * cfgEntrySize);
        }

        // Helper to check if RVA is in exclusion range
        bool IsInExclusionRange(uint rva)
        {
            // Check CFG range
            if (cfgStart > 0 && rva >= cfgStart && rva < cfgEnd)
                return true;
            // Check unwind regions
            foreach (var (start, end) in unwindRegions)
            {
                if (rva >= start && rva < end)
                    return true;
            }
            return false;
        }

        // Method 1: Disassembly-based detection for inline jump tables in .text
        // Scan for: mov/movsxd reg, [base + index*4 + disp32] where disp32 points to .text
        var inlineJumpTableRvas = CollectInlineTextJumpTables(textStart, textEnd);
        foreach (var jtRva in inlineJumpTableRvas)
            jumpTableRvas.Add(jtRva);

        // Method 2: Heuristic scan of data sections
        const int minConsecutiveEntries = 4;

        foreach (var section in _analyzer.PeFile.Sections)
        {
            string name = section.Name ?? "";
            if (name == ".text" || name == ".pdata" || name == ".reloc" || name == ".rsrc" || name == ".xdata")
                continue;

            uint dsRva = section.Rva;
            int dsSize = (int)section.GetPhysicalSize();
            uint dsOffset = (uint)section.Offset;

            if (dsOffset + dsSize > _rawData.Length)
                dsSize = (int)(_rawData.Length - dsOffset);

            if (dsSize < minConsecutiveEntries * 4)
                continue;

            int i = 0;
            while (i <= dsSize - minConsecutiveEntries * 4)
            {
                uint currentRva = dsRva + (uint)i;

                // Skip exclusion regions using range check
                if (IsInExclusionRange(currentRva))
                {
                    i += 4;
                    continue;
                }

                // Count consecutive DWORDs pointing to .text
                int consecutive = 0;
                int j = i;
                while (j + 4 <= dsSize)
                {
                    uint val = BitConverter.ToUInt32(_rawData, (int)dsOffset + j);
                    if (val >= textStart && val < textEnd)
                    {
                        consecutive++;
                        j += 4;
                    }
                    else
                        break;
                }

                if (consecutive >= minConsecutiveEntries)
                {
                    jumpTableRvas.Add(dsRva + (uint)i);
                    i = j;
                }
                else
                {
                    i += 4;
                }
            }
        }

        // Convert jump table RVAs to entry references
        foreach (uint jtRva in jumpTableRvas.OrderBy(r => r))
        {
            var jtOffset = _analyzer.RvaToOffset(jtRva);
            if (jtOffset == null)
                continue;

            int entryIdx = 0;
            while (true)
            {
                uint entryOffset = jtOffset.Value + (uint)(entryIdx * 4);
                if (entryOffset + 4 > _rawData.Length)
                    break;

                uint entryVal = BitConverter.ToUInt32(_rawData, (int)entryOffset);

                // Stop when we hit a value that's not in .text
                if (entryVal < textStart || entryVal >= textEnd)
                    break;

                uint entryRva = jtRva + (uint)(entryIdx * 4);

                // Skip if already processed or in exclusion range
                if (processedEntryRvas.Contains(entryRva) || IsInExclusionRange(entryRva))
                {
                    entryIdx++;
                    continue;
                }

                // Apply filter if specified
                if (filterInsertionRva.HasValue && entryVal < filterInsertionRva.Value)
                {
                    entryIdx++;
                    continue;
                }

                processedEntryRvas.Add(entryRva);
                references.Add(new Reference(
                    RefType.JumpTableEntry,
                    entryRva,
                    entryVal,
                    4, 0, 4
                ));

                entryIdx++;
            }
        }

        return references;
    }

    /// <summary>
    /// Collect inline jump table RVAs from .text section.
    /// Uses function boundaries from .pdata for precise disassembly.
    /// Scans for mov/movsxd with scale=4 memory operands pointing to .text.
    /// </summary>
    private HashSet<uint> CollectInlineTextJumpTables(uint textStart, uint textEnd)
    {
        var jumpTableRvas = new HashSet<uint>();
        var text = _analyzer.GetTextSection();
        if (text == null)
            return jumpTableRvas;

        var textOffset = _analyzer.RvaToOffset(textStart);
        if (textOffset == null)
            return jumpTableRvas;

        int textSize = (int)Math.Min(text.RawSize, _rawData.Length - textOffset.Value);
        var textData = new byte[textSize];
        Array.Copy(_rawData, textOffset.Value, textData, 0, textSize);

        // Get function boundaries from .pdata for more precise disassembly
        var functionRanges = _analyzer.GetFunctionRanges();

        foreach (var (funcStart, funcEnd) in functionRanges)
        {
            if (funcStart < textStart || funcEnd > textEnd)
                continue;

            // Disassemble within this function's boundaries
            ScanFunctionForJumpTables(textData, textStart, funcStart, funcEnd, textEnd, jumpTableRvas);
        }

        return jumpTableRvas;
    }

    /// <summary>
    /// Scan a single function for jump table access patterns.
    /// Uses multi-pass approach: first linear, then targeted scans at aligned offsets.
    /// </summary>
    private void ScanFunctionForJumpTables(byte[] textData, uint textStart, uint funcStart, uint funcEnd,
                                            uint textEnd, HashSet<uint> jumpTableRvas)
    {
        int funcOffset = (int)(funcStart - textStart);
        int funcSize = (int)(funcEnd - funcStart);

        if (funcOffset < 0 || funcOffset + funcSize > textData.Length)
            return;

        int funcEndOffset = funcOffset + funcSize;

        // Pass 1: Linear disassembly from function start
        ScanFromOffset(textData, textStart, funcOffset, funcEnd, textEnd, jumpTableRvas);

        // Pass 2: Try every 16-byte aligned offset within the function
        // This catches code after embedded data that linear scan might miss
        for (int alignedOffset = (funcOffset + 15) / 16 * 16; alignedOffset < funcEndOffset; alignedOffset += 16)
        {
            ScanFromOffset(textData, textStart, alignedOffset, funcEnd, textEnd, jumpTableRvas);
        }
    }

    private void ScanFromOffset(byte[] textData, uint textStart, int offset, uint funcEnd,
                                 uint textEnd, HashSet<uint> jumpTableRvas)
    {
        if (offset < 0 || offset >= textData.Length)
            return;

        ulong rva = textStart + (uint)offset;
        int remaining = textData.Length - offset;
        var codeReader = new ByteArrayCodeReader(textData, offset, remaining);
        var decoder = Decoder.Create(64, codeReader);
        decoder.IP = rva;

        int maxInsns = 30;  // Limit to avoid runaway decoding
        int insnsDecoded = 0;

        while (decoder.IP < funcEnd && insnsDecoded < maxInsns)
        {
            var insn = decoder.Decode();
            if (insn.IsInvalid)
                break;

            insnsDecoded++;

            // Check for mov/movsxd with scale=4 memory operand
            if (insn.Mnemonic == Mnemonic.Mov || insn.Mnemonic == Mnemonic.Movsxd)
            {
                for (int opIdx = 0; opIdx < insn.OpCount; opIdx++)
                {
                    if (insn.GetOpKind(opIdx) == OpKind.Memory)
                    {
                        if (insn.MemoryBase == Register.RIP)
                            continue;

                        if (insn.MemoryIndex != Register.None && insn.MemoryIndexScale == 4)
                        {
                            long disp = (long)insn.MemoryDisplacement64;
                            if (disp < 0)
                                disp = (long)(insn.MemoryDisplacement64 & 0xFFFFFFFF);

                            uint dispUnsigned = (uint)disp;

                            if (dispUnsigned >= textStart && dispUnsigned < textEnd)
                            {
                                jumpTableRvas.Add(dispUnsigned);
                            }
                        }
                    }
                }
            }

            // Stop if we hit a ret or unconditional jmp (end of basic block)
            if (insn.Mnemonic == Mnemonic.Ret ||
                (insn.Mnemonic == Mnemonic.Jmp && insn.Op0Kind == OpKind.NearBranch64))
                break;
        }
    }

    /// <summary>
    /// Collect function pointer references (32-bit RVAs matching .pdata function starts).
    /// Uses range checks instead of HashSets for memory efficiency.
    /// </summary>
    /// <param name="filterInsertionRva">If set, only keep refs where target >= this value</param>
    public List<Reference> CollectFunctionPointerReferences(uint? filterInsertionRva = null)
    {
        var references = new List<Reference>();
        var text = _analyzer.GetTextSection();
        if (text == null)
            return references;

        uint textStart = text.Rva;
        uint textEnd = textStart + text.VirtualSize;

        var functionStarts = _analyzer.GetFunctionStartAddresses();
        if (functionStarts.Count == 0)
            return references;

        // Get exclusion regions as ranges
        var unwindRegions = _analyzer.GetUnwindInfoRegions();

        var (_, cfgInfo) = _analyzer.CollectCfgReferences();
        uint cfgStart = 0, cfgEnd = 0;
        if (cfgInfo.FunctionTableRva != 0 && cfgInfo.FunctionCount > 0)
        {
            int cfgEntrySize = 4;
            if ((cfgInfo.GuardFlags & 0x10000000) != 0)
                cfgEntrySize += (int)((cfgInfo.GuardFlags >> 28) & 0xF);
            cfgStart = cfgInfo.FunctionTableRva;
            cfgEnd = cfgStart + (uint)(cfgInfo.FunctionCount * cfgEntrySize);
        }

        // .pdata exclusion
        var pdataDir = _analyzer.PeFile.OptionalHeader.GetDataDirectory(AsmResolver.PE.File.Headers.DataDirectoryIndex.ExceptionDirectory);
        uint pdataStart = pdataDir.VirtualAddress;
        uint pdataEnd = pdataStart + pdataDir.Size;

        // Helper to check if RVA is in exclusion range
        bool IsInExclusionRange(uint rva)
        {
            if (rva >= pdataStart && rva < pdataEnd) return true;
            if (cfgStart > 0 && rva >= cfgStart && rva < cfgEnd) return true;
            foreach (var (start, end) in unwindRegions)
                if (rva >= start && rva < end) return true;
            return false;
        }

        var processedLocations = new HashSet<uint>();

        // Scan .rdata and .data sections
        foreach (var section in _analyzer.PeFile.Sections)
        {
            string name = section.Name ?? "";
            if (name != ".rdata" && name != ".data")
                continue;

            uint dsRva = section.Rva;
            int dsSize = (int)section.GetPhysicalSize();
            uint dsOffset = (uint)section.Offset;

            if (dsOffset + dsSize > _rawData.Length)
                dsSize = (int)(_rawData.Length - dsOffset);

            for (int i = 0; i < dsSize - 4; i += 4)
            {
                uint ptrRva = dsRva + (uint)i;

                // Skip exclusion regions
                if (IsInExclusionRange(ptrRva) || processedLocations.Contains(ptrRva))
                    continue;

                uint val = BitConverter.ToUInt32(_rawData, (int)dsOffset + i);

                // Check if value is a known function start
                if (functionStarts.Contains(val))
                {
                    // Apply filter if specified
                    if (filterInsertionRva.HasValue && val < filterInsertionRva.Value)
                        continue;

                    processedLocations.Add(ptrRva);
                    references.Add(new Reference(
                        RefType.JumpTableEntry,  // Reuse for consistency
                        ptrRva,
                        val,
                        4, 0, 4
                    ));
                }
            }
        }

        return references;
    }

    /// <summary>
    /// Collect 64-bit VA pointer references (for RELOCS_STRIPPED executables).
    /// </summary>
    public List<Reference> CollectVaPointerReferences()
    {
        var references = new List<Reference>();

        if (!_analyzer.IsRelocsStripped())
            return references;

        var text = _analyzer.GetTextSection();
        if (text == null)
            return references;

        ulong imageBase = _analyzer.ImageBase;
        ulong textStartVa = imageBase + text.Rva;
        ulong textEndVa = imageBase + text.Rva + text.VirtualSize;

        var functionStartVas = new HashSet<ulong>();
        foreach (uint rva in _analyzer.GetFunctionStartAddresses())
            functionStartVas.Add(imageBase + rva);

        var functionRanges = _analyzer.GetFunctionRangesVa();
        if (functionStartVas.Count == 0 && functionRanges.Count == 0)
            return references;

        var processedLocations = new HashSet<uint>();

        // Scan .rdata and .data
        foreach (var section in _analyzer.PeFile.Sections)
        {
            string name = section.Name ?? "";
            if (name != ".rdata" && name != ".data")
                continue;

            uint dsRva = section.Rva;
            int dsSize = (int)section.GetPhysicalSize();
            uint dsOffset = (uint)section.Offset;

            if (dsOffset + dsSize > _rawData.Length)
                dsSize = (int)(_rawData.Length - dsOffset);

            // Scan QWORD-aligned positions
            for (int i = 0; i < dsSize - 8; i += 8)
            {
                uint ptrRva = dsRva + (uint)i;
                if (processedLocations.Contains(ptrRva))
                    continue;

                ulong val = BitConverter.ToUInt64(_rawData, (int)dsOffset + i);

                // Check if value looks like a VA in .text
                if (val >= textStartVa && val < textEndVa)
                {
                    uint targetRva = (uint)(val - imageBase);

                    // High confidence: exact function start
                    if (functionStartVas.Contains(val))
                    {
                        processedLocations.Add(ptrRva);
                        references.Add(new Reference(
                            RefType.VaPtr64,
                            ptrRva,
                            targetRva,
                            8, 0, 8
                        ));
                        continue;
                    }

                    // Medium confidence: within known function range
                    const int tolerance = 128;
                    foreach (var (funcStartVa, funcEndVa) in functionRanges)
                    {
                        if (val >= funcStartVa - tolerance && val <= funcEndVa + tolerance)
                        {
                            processedLocations.Add(ptrRva);
                            references.Add(new Reference(
                                RefType.VaPtr64,
                                ptrRva,
                                targetRva,
                                8, 0, 8
                            ));
                            break;
                        }
                    }
                }
            }
        }

        return references;
    }

    /// <summary>
    /// Get the displacement offset within an instruction.
    /// </summary>
    private int GetDisplacementOffset(Instruction insn)
    {
        // Search for the displacement in instruction bytes
        var insnOffset = _analyzer.RvaToOffset((uint)insn.IP);
        if (insnOffset == null)
            return -1;

        byte[] insnBytes = new byte[insn.Length];
        Array.Copy(_rawData, insnOffset.Value, insnBytes, 0, insn.Length);

        long disp = (long)insn.MemoryDisplacement64;
        byte[] dispBytes;

        if (disp < 0)
            dispBytes = BitConverter.GetBytes((int)disp);
        else
            dispBytes = BitConverter.GetBytes((uint)(disp & 0xFFFFFFFF));

        // Search for pattern (start from offset 1 to skip opcode)
        for (int i = 1; i <= insn.Length - 4; i++)
        {
            if (insnBytes[i] == dispBytes[0] &&
                insnBytes[i + 1] == dispBytes[1] &&
                insnBytes[i + 2] == dispBytes[2] &&
                insnBytes[i + 3] == dispBytes[3])
            {
                return i;
            }
        }

        return -1;
    }

    /// <summary>
    /// Get the displacement offset for RIP-relative instructions.
    /// For RIP-relative, disp32 = target - (instruction_address + instruction_size)
    /// </summary>
    private int GetRipRelativeDisplacementOffset(Instruction insn)
    {
        var insnOffset = _analyzer.RvaToOffset((uint)insn.IP);
        if (insnOffset == null)
            return -1;

        if (insn.Length < 5)  // Need at least 1 byte opcode + 4 byte disp
            return -1;

        byte[] insnBytes = new byte[insn.Length];
        Array.Copy(_rawData, insnOffset.Value, insnBytes, 0, insn.Length);

        // Calculate the expected displacement value
        // disp32 = target - instruction_end
        ulong targetAddr = insn.IPRelativeMemoryAddress;
        ulong insnEnd = insn.IP + (ulong)insn.Length;
        int expectedDisp = (int)(targetAddr - insnEnd);
        byte[] dispBytes = BitConverter.GetBytes(expectedDisp);

        // Search for the displacement (typically at the end of the instruction)
        // Start from offset 1 to skip potential opcode, search backwards from end
        for (int i = insn.Length - 4; i >= 1; i--)
        {
            if (insnBytes[i] == dispBytes[0] &&
                insnBytes[i + 1] == dispBytes[1] &&
                insnBytes[i + 2] == dispBytes[2] &&
                insnBytes[i + 3] == dispBytes[3])
            {
                return i;
            }
        }

        // Fallback: the displacement is usually at the end for RIP-relative
        // For most RIP-relative instructions, disp32 is the last 4 bytes
        return insn.Length - 4;
    }

    private static bool IsConditionalJump(Mnemonic mnemonic)
    {
        // All conditional jump mnemonics in Iced
        return mnemonic == Mnemonic.Jo ||
               mnemonic == Mnemonic.Jno ||
               mnemonic == Mnemonic.Jb ||   // Also: Jc, Jnae
               mnemonic == Mnemonic.Jae ||  // Also: Jnb, Jnc
               mnemonic == Mnemonic.Je ||   // Also: Jz
               mnemonic == Mnemonic.Jne ||  // Also: Jnz
               mnemonic == Mnemonic.Jbe ||  // Also: Jna
               mnemonic == Mnemonic.Ja ||   // Also: Jnbe
               mnemonic == Mnemonic.Js ||
               mnemonic == Mnemonic.Jns ||
               mnemonic == Mnemonic.Jp ||   // Also: Jpe
               mnemonic == Mnemonic.Jnp ||  // Also: Jpo
               mnemonic == Mnemonic.Jl ||   // Also: Jnge
               mnemonic == Mnemonic.Jge ||  // Also: Jnl
               mnemonic == Mnemonic.Jle ||  // Also: Jng
               mnemonic == Mnemonic.Jg ||   // Also: Jnle
               mnemonic == Mnemonic.Jcxz ||
               mnemonic == Mnemonic.Jecxz ||
               mnemonic == Mnemonic.Jrcxz ||
               mnemonic == Mnemonic.Loop ||
               mnemonic == Mnemonic.Loope ||
               mnemonic == Mnemonic.Loopne;
    }
}
