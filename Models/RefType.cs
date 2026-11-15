namespace BinaryScalpel.Models;

/// <summary>
/// Types of references that need fixing after byte insertion.
/// Matches the 15+ reference types from the Python implementation.
/// </summary>
public enum RefType
{
    // Code references (in .text)
    RelCall,          // E8 xx xx xx xx
    RelJmp,           // E9 xx xx xx xx
    RelJcc,           // 0F 8x xx xx xx xx (conditional jump near)
    RelShortJmp,      // EB xx
    RelShortJcc,      // 7x xx (conditional jump short)
    RipRelative,      // [rip+disp32] - data access (mov, lea, cmp, etc.)

    // Relocation table references
    AbsReloc,         // Absolute address in relocation table (VA)

    // Exception handling metadata (.pdata / .xdata)
    PdataBegin,       // .pdata function start (32-bit RVA)
    PdataEnd,         // .pdata function end (32-bit RVA)
    PdataUnwind,      // .pdata unwind info RVA (32-bit RVA)
    UnwindHandler,    // UNWIND_INFO exception/unwind handler RVA

    // Export/Import references
    ExportRva,        // Export table function RVA (32-bit RVA)

    // TLS references
    TlsCallback,      // TLS callback function address (64-bit VA)

    // Security features
    CfgFunction,      // CFG valid call target (32-bit RVA)
    CfgIatEntry,      // CFG IAT entry
    CfgLongJmp,       // CFG longjmp target
    CfgEhCont,        // CFG exception handler continuation

    // Data section references
    JumpTableEntry,   // Jump table entry - 32-bit RVA in data section
    FuncPtrRva,       // Function pointer - 32-bit RVA pointing to function start
    VaPtr64,          // 64-bit VA pointer in data sections (vtables, func ptr arrays)

    // Memory operand displacement pointing to .text (non-RIP-relative)
    Disp32TextPtr,    // disp32 in [base + index*scale + disp32] pointing to .text
    ChainBegin,
    ChainEnd,
    ScopeBegin,
    ScopeEnd,
    ScopeHandler,
    ScopeTarget,
    VolatileAccess,
    VolatileRangeBegin,
    VolatileRangeSize,
    RelTableEntry
}
