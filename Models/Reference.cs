namespace BinaryScalpel.Models;

/// <summary>
/// Represents a reference that may need updating after byte insertion.
/// </summary>
public class Reference
{
    /// <summary>Type of the reference</summary>
    public RefType RefType { get; init; }

    /// <summary>Where the reference is located (RVA)</summary>
    public uint LocationRva { get; init; }

    /// <summary>What it points to (RVA)</summary>
    public uint TargetRva { get; init; }

    /// <summary>Size of the instruction/entry</summary>
    public int InstructionSize { get; init; }

    /// <summary>Offset within instruction to the reference value</summary>
    public int RefOffset { get; init; }

    /// <summary>Size of reference value (1, 4, or 8 bytes)</summary>
    public int RefSize { get; init; }

    public uint AuxRva { get; init; }

    public Reference(RefType refType, uint locationRva, uint targetRva,
                     int instructionSize, int refOffset, int refSize, uint auxRva = 0)
    {
        RefType = refType;
        LocationRva = locationRva;
        TargetRva = targetRva;
        InstructionSize = instructionSize;
        RefOffset = refOffset;
        RefSize = refSize;
        AuxRva = auxRva;
    }

    public override string ToString()
    {
        return $"Ref({RefType}, loc=0x{LocationRva:X}, target=0x{TargetRva:X})";
    }
}

/// <summary>
/// Represents a code cave (region of padding bytes) for potential code injection.
/// </summary>
public class CodeCave
{
    public uint Rva { get; init; }
    public int Size { get; init; }
    public string SectionName { get; init; } = "";
    public uint FileOffset { get; init; }
}

/// <summary>
/// Control Flow Guard information.
/// </summary>
public class CfgInfo
{
    public bool Enabled { get; set; }
    public bool Instrumented { get; set; }
    public uint FunctionTableRva { get; set; }
    public int FunctionCount { get; set; }
    public uint IatEntryTableRva { get; set; }
    public int IatEntryCount { get; set; }
    public uint LongJmpTableRva { get; set; }
    public int LongJmpCount { get; set; }
    public uint EhContTableRva { get; set; }
    public int EhContCount { get; set; }
    public uint GuardFlags { get; set; }
}

/// <summary>
/// Represents a zone where bytes shift by a specific amount.
/// </summary>
public class ShiftZone
{
    /// <summary>Start of this zone (inclusive)</summary>
    public uint StartRva { get; init; }

    /// <summary>End of this zone (exclusive) - start of padding that absorbs</summary>
    public uint EndRva { get; init; }

    /// <summary>How many bytes to shift in this zone</summary>
    public int ShiftAmount { get; init; }

    /// <summary>RVA of padding that absorbs the shift</summary>
    public uint AbsorbingPaddingRva { get; init; }

    /// <summary>Size of that padding</summary>
    public int AbsorbingPaddingSize { get; init; }

    public override string ToString()
    {
        return $"Zone(0x{StartRva:X}-0x{EndRva:X}, shift={ShiftAmount})";
    }
}

/// <summary>
/// Results of analyzing the impact of an insertion.
/// </summary>
public class ImpactAnalysis
{
    public uint InsertionRva { get; init; }
    public int InsertionSize { get; init; }
    public uint AffectedRangeStart { get; init; }
    public uint AffectedRangeEnd { get; init; }
    public int AvailablePadding { get; init; }
    public bool NeedsSectionExpansion { get; init; }

    // Padding regions found (rva, size)
    public List<(uint Rva, int Size)> PaddingRegions { get; init; } = new();
    public int TrailingPadding { get; init; }

    // Shift zones for segmented absorption
    public List<ShiftZone> ShiftZones { get; init; } = new();
    public bool UseSegmentedAbsorption { get; init; }

    // References that need fixing
    public List<Reference> RelativeRefs { get; init; } = new();      // call/jmp/jcc rel32
    public List<Reference> RipRelativeRefs { get; init; } = new();   // [rip+disp32] data access
    public List<Reference> AbsoluteRefs { get; init; } = new();      // from .reloc table
    public List<Reference> MetadataRefs { get; init; } = new();      // .pdata, exports, TLS
    public List<Reference> CfgRefs { get; init; } = new();           // CFG tables
    public List<Reference> JumpTableRefs { get; init; } = new();     // Jump table entries

    // Short jumps that need expansion
    public List<Reference> ShortJumpsNeedingExpansion { get; init; } = new();
    public int ChainReactionExtraBytes { get; init; }
    public List<Reference> RefsToInsertionPoint { get; } = new();
    public List<Reference> RelocsInMovedCode { get; } = new();
    public List<(uint Rva, string Reason)> UnresolvedRelativeTables { get; } = new();
    public int DuplicateClaimsSkipped { get; set; }
    public int CodeRefsInDataSkipped { get; set; }

    // CFG info
    public CfgInfo? CfgInfo { get; set; }

    // Feasibility assessment
    public bool IsFeasible { get; set; } = true;
    public List<string> BlockingReasons { get; init; } = new();
}

/// <summary>
/// Information about a PE section.
/// </summary>
public class SectionInfo
{
    public string Name { get; init; } = "";
    public uint Rva { get; init; }
    public uint VirtualSize { get; init; }
    public uint RawSize { get; init; }
    public uint RawOffset { get; init; }
    public uint Characteristics { get; init; }

    public bool IsExecutable => (Characteristics & 0x20000000) != 0;
    public bool IsReadable => (Characteristics & 0x40000000) != 0;
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
}
