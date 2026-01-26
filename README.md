# BinaryScalpel.NET

**Precision Binary Surgery for x64 PE Executables - C# Implementation**

BinaryScalpel.NET is a C#/.NET port of the [BinaryScalpel](https://github.com/user/BinaryScalpel) Python toolkit for PE (Portable Executable) binary modification. It enables surgical insertion of bytes at arbitrary locations within executables using the novel **Segmented Absorption Algorithm** that minimizes the number of references requiring modification.

## Disclaimer

**BinaryScalpel.NET is a research prototype, NOT a production-ready tool.**

This tool was developed as part of security research to explore the feasibility of precise in-place binary modification. While it works successfully on many executables, it is **not guaranteed to produce correct results in all cases**.

**Important considerations:**
- Success rate varies depending on compiler, linker, and executable complexity
- Some reference types (C++ EH metadata, RTTI, etc.) are not fully handled
- Failed patches may produce executables that crash or behave unexpectedly
- Always test patched executables thoroughly in isolated environments
- **DO NOT** use in production or critical systems without extensive validation

**For production/operational use:**
- Consider this tool as a starting point for further development
- Additional reference type handlers may be needed for specific targets
- Manual verification of patched binaries is strongly recommended
- Use at your own risk

---

## Features

- **Method 3: In-Place Byte Insertion** - The flagship feature for true in-place binary modification
- **Segmented Absorption Algorithm** - Intelligently distributes byte shifts across multiple padding regions to minimize reference fixes
- **Comprehensive Reference Fixing** - Automatically handles control flow, RIP-relative data access, relocations, exception handlers, exports, TLS callbacks, CFG tables, UNWIND_INFO handlers, jump tables, Entry Point, data section pointers, and inline .text displacement references
- **Smart Strategy Selection** - Automatically chooses between segmented absorption and whole-shift based on available padding distribution
- **Safe Padding Detection** - Uses disassembly-verified instruction boundaries to avoid mistaking instruction operands for padding
- **Multi-Pass Disassembly** - Function-boundary-aware scanning using .pdata for accurate inline jump table detection
- **CFG Auto-Disable** - Automatically disables Control Flow Guard when modifying code
- **Entry Point Handling** - Configurable Entry Point behavior for testing scenarios
- **NOP Test Mode** - Quick testing with `-n COUNT` to insert NOP bytes
- **Feasibility Analysis** - Pre-flight checks before any modification
- **High Performance** - Leverages the [Iced](https://github.com/icedland/iced) disassembler for fast, accurate x64 disassembly

## Installation

### Prerequisites

- .NET 8.0 SDK or later
- Windows, Linux, or macOS

### Build from Source

```bash
git clone https://github.com/senzee1984/BinaryScalpelDotNet.git
cd BinaryScalpelDotNet
dotnet build -c Release
```

### Dependencies

| Package | Purpose |
|---------|---------|
| [AsmResolver](https://github.com/Washi1337/AsmResolver) | PE file parsing and manipulation |
| [Iced](https://github.com/icedland/iced) | High-performance x64 disassembly |

## Quick Start

```bash
# Analyze insertion impact - analysis only
dotnet run -c Release -- target.exe -n 16

# Test mode: insert N NOP bytes at Entry Point
dotnet run -c Release -- target.exe -n 176 -o patched.exe

# Insert at specific address
dotnet run -c Release -- target.exe -a 0x1050 -n 16 -o patched.exe

# Insert hex payload
dotnet run -c Release -- target.exe -a 0x1050 -x "4883EC20" -o patched.exe

# Show CFG information
dotnet run -c Release -- target.exe --cfg

# List code caves
dotnet run -c Release -- target.exe --list-caves

# Analyze with debug output
dotnet run -c Release -- target.exe -n 176 --debug

# Test patched executable (Windows only)
dotnet run -c Release -- target.exe -n 176 -o patched.exe --test
```

## Command Line Options

| Option | Description |
|--------|-------------|
| `-a, --address <RVA>` | Insertion RVA (hex, e.g., 0x1000). Defaults to Entry Point |
| `-o, --output <file>` | Output PE file. Auto-generates if not specified |
| `-n, --nop <count>` | Insert N NOP bytes (0x90) for testing |
| `-x, --hex <string>` | Hex string payload (e.g., '4831C0C3') |
| `-b, --bin <file>` | Binary file containing payload |
| `--analyze` | Analyze and list all references in the PE |
| `--cfg` | Show CFG (Control Flow Guard) information |
| `--list-caves` | List all code caves (sorted by size) |
| `--debug` | Show debug information for troubleshooting |
| `--disasm <RVA:SIZE>` | Disassemble at RVA for N bytes |
| `-t, --test` | Run patched executable after creation (Windows only) |

---

## Technical Deep Dive: Method 3

### Segmented Absorption Algorithm

The core innovation of BinaryScalpel. When inserting N bytes, instead of shifting all subsequent code by N bytes (which affects many references), the algorithm distributes the shift across multiple padding regions.

```
Traditional Approach (Whole Shift):
  Insert 20 bytes -> Everything shifts by 20 -> Many references to fix

Segmented Absorption:
  Insert 20 bytes at 0x1000

  Zone 1: 0x1000-0x1100 shifts by 20, absorbed by 12-byte padding
  Zone 2: 0x1100-0x1200 shifts by 8,  absorbed by 5-byte padding
  Zone 3: 0x1200-0x1300 shifts by 3,  absorbed by 3-byte padding
  Zone 4: 0x1300+        shifts by 0  (unaffected!)
```

### Reference Types Handled

| Reference Type | Detection Source | Fix Method |
|----------------|------------------|------------|
| Relative Call (E8) | Code disassembly | Adjust rel32: `new = old + (target_shift - loc_shift)` |
| Relative Jump (E9) | Code disassembly | Adjust rel32: `new = old + (target_shift - loc_shift)` |
| Conditional Jump (0F 8x) | Code disassembly | Adjust rel32 |
| Short Jump (EB, 7x) | Code disassembly | Adjust rel8 (check overflow) |
| **RIP-Relative Memory** | Code disassembly | Adjust disp32: `new = old + (target_shift - loc_shift)` |
| Absolute Address | .reloc table | Add shift to VA |
| Exception Handler Begin/End | .pdata table | Add shift to RVA |
| **UNWIND_INFO Handler** | UNWIND_INFO structures | Add shift to handler RVA |
| Export Function | Export Directory | Add shift to RVA |
| TLS Callback | TLS Directory | Add shift to VA |
| CFG Entry | Load Config | Add shift to RVA |
| **Jump Table Entry** | Disassembly + Heuristic + Inline .text | Add shift to RVA |
| **Inline Jump Table (.text)** | Multi-pass function disassembly | Add shift to RVA (with location_shift) |
| **Entry Point** | PE Optional Header | Add shift to RVA |
| **Function Pointer (32-bit RVA)** | Match .pdata function starts | Add shift to RVA |

### RIP-Relative Addressing

In x64 code, most memory accesses use RIP-relative addressing:

```asm
mov rax, [rip+0x1234]         ; Load global variable
lea rcx, [rip+0x5678]         ; Get address of string/data
call qword ptr [rip+0x9ABC]   ; Call via IAT (indirect)
cmp dword ptr [rip+0x100], 0  ; Compare with global
movdqa xmm0, [rip+0x200]      ; SSE aligned load
```

**Key insight**: RIP-relative is NOT covered by .reloc table. BinaryScalpel.NET detects these via Iced's operand analysis.

### Jump Table Detection

Switch statements in C/C++ often compile to indirect jumps via jump tables:

```asm
; Pattern: Table in .rdata or inline in .text
lea rax, [rip + jump_table]
movsxd rcx, dword ptr [rax + rdx*4]
add rcx, rax
jmp rcx
```

BinaryScalpel.NET uses multiple methods to detect jump tables:

1. **Disassembly Analysis** - Finds `lea` + `movsxd` + `add` + `jmp` patterns
2. **Heuristic Scanning** - Looks for consecutive DWORDs in `.rdata` pointing to `.text`
3. **Inline .text Detection** - Multi-pass function-based scanning using .pdata boundaries

### Entry Point Handling

The Entry Point (AddressOfEntryPoint in PE Optional Header) behavior:
- **Normal mode**: EP shifts when insertion point is before it
- **NOP test mode**: EP stays at NOP sled start for easy testing

---

## Difficulty Hierarchy

Understanding what's easy vs. hard helps set expectations:

| Category | Difficulty | Why |
|----------|------------|-----|
| Code jumps (E8/E9/0F 8x) | Easy | Fixed opcode format, disassembly reliable |
| RIP-relative | Easy | Fixed ModR/M encoding pattern |
| PE metadata (.pdata, exports) | Easy | Documented structures, fixed locations |
| Jump tables | Medium | Need disassembly to find, heuristics for boundaries |
| 32-bit RVA in data | Hard | No markers, could be anything |
| Inline .text displacement | Hard | Requires multi-pass disassembly |
| C++ compiler metadata | Very Hard | Compiler-version-specific, undocumented |

---

## Unimplemented Features

The following features from the Python version are not yet implemented in the C# port. This section explains their purpose, impact, and implementation complexity.

### 1. Short Jump Chain Reaction

**What it is:**
When bytes are inserted, short jumps (2-byte, +-127 range) may exceed their range and need expansion to near jumps (5-6 bytes). This expansion adds more bytes, potentially causing other short jumps to overflow - a chain reaction.

**Current behavior:** Tool detects overflow and reports "not feasible" rather than corrupting the binary.

**Impact of not implementing:** Blocks some large insertions that could theoretically work with automatic expansion.

**Importance:** Medium-High - The segmented absorption strategy minimizes shifts, so this rarely triggers. But it's a hard blocker when it does.

**Implementation complexity:** High
- Iterative algorithm needed (expand -> reanalyze -> repeat until stable)
- Must handle circular dependencies
- Must verify padding still sufficient after all expansions
- Risk of infinite loops if not carefully implemented
- Every expansion changes all subsequent offsets

**Bug risk:** High - Off-by-one errors, infinite loops, incorrect offset recalculation

---

### 2. MSVC C++ Full Exception Handling

**What it is:**
MSVC C++ exception handling uses data structures containing RVAs:
- `FuncInfo` - try/catch block descriptions
- `TryBlockMapEntry` - try block start/end RVAs
- `IPtoStateMapEntry` - instruction pointer to EH state mapping
- `UnwindMapEntry` - stack unwinding actions

**Current behavior:** Only UNWIND_INFO handler RVAs are updated (via .pdata parsing).

**Impact of not implementing:** If C++ exceptions are thrown in affected code regions, wrong catch blocks may execute or stack unwinding fails, causing crashes or undefined behavior.

**Importance:** Medium - Only affects C++ code using exceptions in the affected range. C code and exception-free C++ are unaffected. Many system utilities don't throw exceptions in typical code paths.

**Implementation complexity:** High
- Structures are compiler-version dependent
- Deeply nested (FuncInfo -> TryBlockMap -> HandlerType -> ...)
- Some fields are relative offsets, not RVAs
- x86 vs x64 use different EH mechanisms
- Must parse UNWIND_INFO to find FuncInfo pointers

**Bug risk:** High - Complex parsing, version-dependent layouts, easy to miss nested structures

---

### 3. RTTI Structures

**What it is:**
C++ Run-Time Type Information for `dynamic_cast` and `typeid`:
- `RTTICompleteObjectLocator`
- `RTTIClassHierarchyDescriptor`
- `RTTIBaseClassDescriptor`
- `RTTITypeDescriptor`

**Current behavior:** Not handled.

**Impact of not implementing:** `dynamic_cast` returns wrong results or crashes. `typeid` returns incorrect type info.

**Importance:** Low-Medium
- Many programs disable RTTI (`/GR-`) for performance
- System utilities rarely use `dynamic_cast`
- Vtable function pointers (the critical part) ARE handled via relocations

**Implementation complexity:** Medium
- Structures are documented
- Need to identify RTTI data in .rdata by signature
- Hierarchical parsing required

**Bug risk:** Medium - Structures are complex but well-documented

---

### 4. Delay-Load Imports

**What it is:**
DLLs loaded on first use rather than at startup. Contains:
- `ImgDelayDescr` with RVAs to delay-load IAT, INT, thunks
- Thunk code in .text that calls `__delayLoadHelper2`

**Current behavior:** Not handled.

**Impact of not implementing:** First call to delay-loaded function crashes if thunks are in affected range.

**Importance:** Low-Medium
- Not all programs use delay-load imports
- Thunks usually grouped together, easy to avoid
- If insertion point is elsewhere, no issue

**Implementation complexity:** Low-Medium
- Well-documented PE structure
- Simpler than EH or RTTI
- Main work: parse descriptor, update thunk references

**Bug risk:** Low - Straightforward structure, clear specification. Even if a bug is introduced, it only affects executables that use delay-load imports (limited blast radius).

---

### Feature Priority Summary

| Feature | Importance | Complexity | Bug Risk | Recommendation |
|---------|-----------|------------|----------|----------------|
| Short Jump Chain | Medium-High | High | High | Defer - current "refuse if overflow" is safe |
| MSVC C++ EH | Medium | High | High | Defer - only matters for C++ exceptions |
| RTTI | Low-Medium | Medium | Medium | Low priority - rare in system utilities |
| Delay-Load | Low-Medium | Low-Medium | Low | Easiest to add if needed |

---

## Development History & Bug Fixes

### Key Bugs Fixed During C# Port

| Bug | Issue | Root Cause | Fix |
|-----|-------|------------|-----|
| CFG Function Table Offset | TLS corruption, crash in `ntdll!LdrpAllocateTlsEntry` | Read `GuardCFFunctionTable` from offset 0x78 instead of 0x80 | Corrected IMAGE_LOAD_CONFIG_DIRECTORY64 field offsets |
| CFG Function Count Offset | Massive over-scanning, memory corruption | Read `GuardCFFunctionCount` from offset 0x80 instead of 0x88 | Corrected offset to 0x88 |
| Inline Jump Tables in .text | Missing jump table references | Only scanned data sections, not inline .text tables | Added multi-pass function-based scanning using .pdata boundaries |

### Inherited Bug Fixes from Python Version

The C# implementation incorporates fixes for 29 bugs discovered during Python development, including:

- Instruction operands mistaken for padding
- RIP-relative addressing not handled
- Gap-jumping disassembly for embedded data
- UNWIND_INFO handler updates
- CFG auto-disable
- Jump table detection (data + inline .text)
- Entry Point auto-update
- 64-bit VA pointer detection
- Section tail padding detection
- And many more (see Python repository for full history)

---

## Architecture

```
BinaryScalpel.NET
├── Core/
│   ├── PeAnalyzer.cs              # PE structure analysis
│   │   ├── CollectRelocationReferences()
│   │   ├── CollectPdataReferences()
│   │   ├── CollectUnwindHandlerReferences()
│   │   ├── CollectCfgReferences()
│   │   ├── CollectExportReferences()
│   │   ├── CollectTlsReferences()
│   │   ├── GetFunctionStartAddresses()
│   │   └── GetFunctionRanges()
│   │
│   ├── Disassembler.cs            # Iced-based disassembly
│   │   ├── CollectCodeReferences()
│   │   ├── CollectJumpTableReferences()
│   │   ├── CollectInlineTextJumpTables()
│   │   ├── CollectFunctionPointerReferences()
│   │   └── CollectVaPointerReferences()
│   │
│   ├── ImpactAnalyzer.cs          # Feasibility analysis
│   │   ├── Analyze()
│   │   ├── FindAffectedRangeEnd()
│   │   ├── FindSafePaddingRegions()
│   │   └── Strategy selection
│   │
│   └── InPlaceInserter.cs         # Method 3 insertion
│       ├── PerformInsertion()
│       ├── FixRelativeReference()
│       ├── FixRipRelativeReference()
│       ├── FixAbsoluteReference()
│       ├── FixMetadataReference()
│       ├── FixCfgReference()
│       └── FixJumpTableReference()
│
├── Models/
│   ├── Reference.cs               # Reference types
│   ├── ShiftZone.cs              # Shift zone model
│   └── ImpactAnalysis.cs         # Analysis results
│
└── Program.cs                     # CLI entry point
```

---

## Comparison: Python vs C# Implementation

| Aspect | Python (BinaryScalpel) | C# (BinaryScalpel.NET) |
|--------|------------------------|------------------------|
| Disassembler | Capstone | Iced |
| PE Parser | pefile | AsmResolver |
| Performance | Slower (interpreted) | Faster (compiled) |
| Methods | 1, 2, 3 | 3 only |
| Assembly input | Yes (Keystone) | No |
| Payload types | Assembly, hex, binary | Hex, binary, NOP |
| Test mode | Yes | Yes (with --test flag) |

---

## Troubleshooting

### "Insertion point is not at an instruction boundary"
Your specified address falls inside a multi-byte instruction. Use one of the suggested alternatives.

### "FAST_FAIL_GUARD_ICALL_CHECK_FAILURE" crash
CFG wasn't disabled properly. Check if `GuardFlags` was cleared in the output file.

### "Access violation" at runtime
Possible causes:
1. **Misaligned SSE access** - Use 16-byte-aligned insertion sizes
2. **Missing reference** - A reference type not yet handled
3. **Data mistaken for code** - Edge case with embedded data

### "METHOD 3 INSERTION IS NOT FEASIBLE"
The insertion would exceed available padding. Solutions:
1. Use a smaller insertion size
2. Choose an insertion point closer to the start of .text
3. Use the Python version with Method 1 or 2

---

## Test Results

Tested with 77 Sysinternals and other executables using 176-byte NOP insertion:

| Status | Count | Notes |
|--------|-------|-------|
| PASS | 74 | Works correctly |
| Fixed | 3 | coreinfo64, procdump64, notmyfault64 (CFG offset bug) |

The CFG offset bug caused ~4% of executables to fail. After fixing the `IMAGE_LOAD_CONFIG_DIRECTORY64` field offsets, all tested executables now work correctly.

---

## License

MIT License

**Research Notice**: This software is provided for educational and research purposes. The authors make no warranties regarding its fitness for any particular purpose. Users assume all responsibility for verifying the correctness of patched binaries.

## Credits

- **Original Python Implementation**: [BinaryScalpel](https://github.com/user/BinaryScalpel) by Corvus (Ziyi)
- **C# Port**: Developed with assistance from Claude Code (Anthropic)
- **Disassembler**: [Iced](https://github.com/icedland/iced) by icedland
- **PE Parser**: [AsmResolver](https://github.com/Washi1337/AsmResolver) by Washi

---

*BinaryScalpel.NET: Precision binary surgery, now in C#.*
