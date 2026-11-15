# BinaryScalpel

**A desktop workbench for precise edits to native x64 Windows PE binaries.**

BinaryScalpel lets you inspect instructions, choose an insertion point, preview the resulting image, and export a separate patched copy. Its main editing primitive creates space inside an existing code section by shifting instructions into available padding and repairing affected references.

The repository now contains the C#/.NET GUI and its shared engine. The earlier repository contents have been replaced; their history remains available in Git.

## Features

- Disassembly, hex bytes, sections, image properties, and a patched preview.
- NOP, hex, raw BIN, and assembly inputs through the built-in PIC editor.
- Three methods: **in-place insertion**, **new section**, and **code cave**.
- Displacement zones, filterable reference repairs, and byte changes.
- A compact GUI summary, with every address and repair record in the saved technical report.
- Midnight and pale-blue daylight themes.

Analysis prepares and verifies an in-memory candidate. Export checks the source fingerprint again and writes a separate file. Configuration changes invalidate the previous preview. The application does not run patched executables.

## Build and run

Use Windows x64 with the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0).

~~~powershell
git clone https://github.com/senzee1984/BinaryScalpel.git
cd BinaryScalpel

# Optional for NOP / hex / BIN; required for the PIC editor.
powershell -ExecutionPolicy Bypass -File Tools/install-nasm.ps1

dotnet run --project Desktop/BinaryScalpel.Desktop.csproj -c Release
~~~

The setup script downloads **NASM 3.01** from its official distribution, verifies the pinned SHA-256, and extracts it locally. Builds then copy NASM and its license into the application output. It does not install a system-wide package.

You can also supply an existing NASM executable through `BINARYSCALPEL_NASM`, the application's `tools/nasm.exe`, or `PATH`.

Open a document and payload at startup:

~~~powershell
dotnet run --project Desktop/BinaryScalpel.Desktop.csproj -c Release -- --file C:/samples/example.exe --bin C:/samples/demo.bin --dark
~~~

Use `--light` for the daylight theme. The chosen theme is remembered in `%LOCALAPPDATA%/BinaryScalpel/desktop.json`.

### Publish a framework-dependent single-file Windows build

~~~powershell
dotnet publish Desktop/BinaryScalpel.Desktop.csproj -c Release -p:PublishProfile=FolderProfile
~~~

The output is `pub/BinaryScalpel.Desktop.exe` at the repository root. It is a Windows x64 single-file build and **does not embed the .NET runtime**; the target machine needs the .NET 10 x64 runtime. Managed dependencies, Avalonia's native libraries, and NASM with its license (when installed before publishing) are bundled and extracted at startup. No Python runtime is needed.

## Workflow

1. Open or drop a native EXE/DLL into the workbench.
2. Choose a method and location. All three methods accept RVA, VA, or file offset; double-click an instruction or use **Entry point** / **Use selected**. Methods 1/2 use this location as the inline hook, including locations inside a function.
3. Select a payload. For assembly, open the PIC editor, write code or choose a template, and use **Compile / check** for diagnostics.
4. Select **Analyze insertion**. Review placement, reference repairs, byte changes, and patched disassembly.
5. Select **Export patched copy** and choose a new filename.

Addresses are hexadecimal. The location field explicitly selects RVA, VA, or file offset. **Analysis report → At a glance** presents the result and impact without rendering the full technical log; **Save report** retains the full details.

| Shortcut | Action |
| --- | --- |
| `Ctrl+O` | Open a binary |
| `Ctrl+G` | Focus RVA navigation |
| `Ctrl+Enter` | Analyze the configured edit |
| `Ctrl+Shift+S` | Export the verified candidate |

## Insertion methods

| Method | Placement and execution | Scope |
| --- | --- | --- |
| **In-place · Method 3** | Creates space at the selected instruction by absorbing displacement into padding. Repairs affected branches, RIP-relative operands, and supported PE metadata. | Main workflow. Existing section placement, permissions, and file length remain unchanged. |
| **New section · Method 1** | Patches the selected hook with a JMP to a new R-X section: relocated original instructions → payload → JMP back after the overwritten span. | Requires a free, zero-filled section-header slot; no header expansion. PE entry point stays unchanged. |
| **Code cave · Method 2** | Uses the same inline trampoline in a selected existing cave. Adds execute permission to its section if needed. | Requires one contiguous cave for the restored instructions, payload and 5-byte return jump. PE entry point stays unchanged. |

Methods 1 and 2 follow the whitepaper and Python prototype's execution order. Complete original instructions totaling at least five bytes are replaced by a five-byte near JMP and any required NOP padding. The copied instructions run **before** the payload. Their rel32 branch/call and RIP-relative disp32 operands are adjusted; short branches are rejected, matching the prototype. The return target is `hook RVA + overwritten instruction length`, not the PE entry point.

The plan separates **hook footprint**, **detached space**, and file alignment. For example, a seven-byte original instruction and a 16-byte payload require `7 restored + 16 payload + 5 return JMP = 28 B` in the new section/cave, plus `5 JMP + 2 NOP = 7 B` at the hook: **35 B total** before alignment. A new section can still allocate 512 raw bytes for this 28-byte block.

For Method 1, enter a unique **Section name** of 1–8 printable ASCII characters (default `.hook`). The plan shows the hook, trampoline, payload and return addresses, space breakdown, raw allocation and file growth. An existing overlay is preserved after the new section; the Security directory's file offset follows it, as in the Python prototype. For Method 2, use **Find candidates** to list caves by section, RVA and capacity, then choose one or leave **Automatic** selected to use the largest eligible candidate. Changing the hook or payload clears the selection and requires fresh analysis. **Patched preview** has separate **Hook site** and **Trampoline** views.

Code-cave discovery scans zero/`CC` runs in readable or executable sections. It additionally filters `.text` through instruction-aware padding so zero bytes inside instruction operands are not used; it excludes the hook span, declared data-directory ranges and unreachable placements. These checks are stricter than the prototype's raw scan, but candidates remain heuristic. Review them before exporting, especially outside `.text`. A selected non-executable section gains execute permission, and its virtual size may grow within its existing mapped/raw span.

For in-place insertion exactly at the original entry point, the entry point remains at the new bytes. Existing direct branches to that address follow the moved original instruction and bypass the inserted bytes. Inserting elsewhere updates the entry point only if its original instruction moves.

## PIC editor and templates

The editor assembles **NASM x64 flat binaries** locally. It supplies `BITS 64`, `default rel`, `ORG`, and these symbols:

- `BS_ORIGIN`: the payload's final RVA.
- `IAT_<FunctionName>`: the RVA of an imported function's normal IAT slot, discovered in the current PE. For example, `IAT_LoadLibraryA` exists only when that function is imported.

Two starting templates are included:

- **Aligned template** saves general-purpose registers, flags, and XMM0–5; aligns the stack to 16 bytes; reserves Windows x64 shadow space; and restores the saved state.
- **MessageBox template** adds a local “Hello from BinaryScalpel” dialog. It uses an existing `MessageBoxA` import, or the host's `LoadLibraryA` and `GetProcAddress` imports to resolve it. Missing prerequisites produce an explanatory message.

The templates derive the current image base from RIP and use IAT-relative addressing, so they do not bake in runtime DLL addresses. The editor lists available import symbols. Assembly is rebuilt for the actual placement during analysis, including a placement/size convergence check. For Methods 1/2, `BS_ORIGIN` and `ORG` point to the payload **after** the restored instructions, not to the start of the trampoline.

Payloads must restore the state they change and **fall through** to the continuation. Do not end an insertion payload with `RET`. No unwind metadata is generated for added code. User-written assembly is not automatically proven position-independent; external absolute addresses, changed calling conventions, and AVX state require your own handling. Normal imports are supported; delay-load resolution is not synthesized.

## Validation

Build and run the self-contained checks on Windows after setting up NASM:

~~~powershell
dotnet build Tests/BinaryScalpel.Regression.csproj -c Release
dotnet Tests/bin/Release/net10.0/BinaryScalpel.Regression.dll --self-test
~~~

The suite generates its own PE fixtures. It checks address conversion, instruction boundaries, short-branch limits, padding exclusions, reference-discovery caching, preview invalidation, source-change detection, new-section and cave placement, return jumps, overlay preservation, assembler diagnostics, and templates. Generated programs are actually run before and after each method. Non-entry hooks containing ordinary MOV, RIP-relative MOV and rel32 CALL instructions must restore the originals before running the payload and produce the expected exit code. Test failures are written to the console without an unhandled-exception dialog.

Additional checks accept locally supplied samples:

~~~powershell
# Core checks against a supplied native x64 test image.
dotnet Tests/bin/Release/net10.0/BinaryScalpel.Regression.dll --self-test C:/samples/example.exe artifacts/regression/custom

# Optional independent comparison with the separately supplied Python prototype.
python Tests/parity.py --baseline C:/research/BinaryScalpel.py --samples C:/samples

# Methods 1/2: compare entire output files, using the same selected cave in both implementations.
# Run --self-test first. Omit --samples to use generated fixtures only.
python Tests/placement_parity.py --baseline C:/research/BinaryScalpel.py --samples C:/samples

# Measure open, initial analysis, repeated analysis, and export separately.
dotnet Tests/bin/Release/net10.0/BinaryScalpel.Regression.dll --benchmark C:/samples/example.exe C:/samples/demo.bin artifacts/performance/run
~~~

The optional Python comparison requires `pefile`, `capstone`, and `keystone-engine`. Neither third-party test executables nor payload samples are committed to this repository.

## Current boundaries

- Editing targets native AMD64 images, primarily MSVC-style layouts. PE32 inspection is available, but editing is disabled. Managed assemblies are outside the editing scope.
- In-place insertion blocks overflowing short branches, moved relocation storage, and unresolved affected relative switch tables; it does not automatically expand short jumps.
- Supported repairs include direct relative branches, RIP-relative operands, relocation-backed pointers, `.pdata` boundaries, supported unwind handlers, exports, TLS callbacks, CFG tables, and code-backed jump tables. Discovery is not complete for every compiler or binary.
- Full MSVC C++ exception metadata, RTTI, packed/obfuscated images, and arbitrary compiler conventions are not comprehensively handled.
- The in-place engine repairs CFG entries and clears CFG flags, matching the research prototype. Methods 1 and 2 preserve existing CFG metadata.
- Methods 1/2 do not generate trampoline unwind metadata or repair incoming branches/pointers into the overwritten span. Restored RET/JMP/conditional control flow may bypass the payload; use a suitable hook. Base-relocation storage in overwritten bytes, branches back into that span, unsupported relative forms and out-of-range rel32 displacements are rejected. Raw disassembly cannot prove every arbitrary address is a valid instruction boundary.
- Hooking the entry point does not run before TLS callbacks. Interior hooks execute when the program reaches the selected location.
- Modifying an image invalidates its Authenticode signature. Signatures are not renewed. Static verification and generated runtime fixtures do not establish correctness for every input program.

## Source layout

~~~text
Core/                 PE analysis, reference discovery, in-place insertion
Models/               Engine data models
Desktop/              Avalonia workbench, editor, view models and services
Tests/                Regression fixtures, runtime checks, parity and benchmarks
Tools/install-nasm.ps1 Optional local assembler setup
Program.cs            Method 3 command-line interface
~~~

The CLI shares the in-place engine. Use `dotnet run --project BinaryScalpel.NET.csproj -- --help` for its options. New-section, code-cave, and assembly workflows are currently exposed through the desktop application.

Built with [Avalonia](https://avaloniaui.net/), [Iced](https://github.com/icedland/iced), [AsmResolver](https://github.com/Washi1337/AsmResolver), and optionally [NASM](https://www.nasm.us/). PE layout follows Microsoft's [PE format documentation](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format); assembly uses NASM's [flat-binary output](https://www.nasm.us/doc/nasm09.html).

## License

MIT. Third-party components retain their own licenses. NASM's BSD-2-Clause notice is copied alongside its executable when included in a build.
