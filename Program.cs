using System.CommandLine;
using System.CommandLine.Invocation;
using BinaryScalpel.Core;
using BinaryScalpel.Models;

namespace BinaryScalpel;

class Program
{
    static async Task<int> Main(string[] args)
    {
        var rootCommand = new RootCommand("BinaryScalpel.NET - PE Byte Inserter for Security Research");

        // Arguments
        var exeArg = new Argument<FileInfo>("exe", "Input PE executable");

        // Options
        var methodOption = new Option<int?>(
            aliases: new[] { "-m", "--method" },
            description: "Injection method: 3=In-place insertion (only Method 3 supported currently)");
        methodOption.AddValidator(result =>
        {
            var val = result.GetValueOrDefault<int?>();
            if (val.HasValue && val.Value != 3)
                result.ErrorMessage = "Only Method 3 (in-place insertion) is currently supported";
        });

        var addressOption = new Option<string?>(
            aliases: new[] { "-a", "--address" },
            description: "Insertion RVA (hex, e.g., 0x1000). Defaults to Entry Point if not specified");

        var outputOption = new Option<string?>(
            aliases: new[] { "-o", "--output" },
            description: "Output PE file. Auto-generates if not specified");

        var sizeOption = new Option<int>(
            aliases: new[] { "-s", "--size" },
            getDefaultValue: () => 0,
            description: "Insertion size for analysis (method 3)");

        var nopOption = new Option<int>(
            aliases: new[] { "-n", "--nop" },
            getDefaultValue: () => 0,
            description: "Test mode: insert N NOP bytes (0x90) at address (method 3)");

        var hexOption = new Option<string?>(
            aliases: new[] { "-x", "--hex" },
            description: "Hex string payload (e.g., '4831C0C3')");

        var binOption = new Option<FileInfo?>(
            aliases: new[] { "-b", "--bin" },
            description: "Binary file containing payload");

        var listCavesOption = new Option<bool>(
            aliases: new[] { "--list-caves" },
            description: "List all code caves (sorted by size, largest first)");

        var analyzeOption = new Option<bool>(
            aliases: new[] { "--analyze" },
            description: "Analyze and list all references in the PE");

        var cfgOption = new Option<bool>(
            aliases: new[] { "--cfg" },
            description: "Show CFG (Control Flow Guard) information");

        var debugOption = new Option<bool>(
            aliases: new[] { "--debug" },
            description: "Show debug information for troubleshooting");

        var disasmOption = new Option<string?>(
            aliases: new[] { "--disasm" },
            description: "Disassemble at RVA (hex) for N bytes, format: RVA:SIZE");

        var testOption = new Option<bool>(
            aliases: new[] { "-t", "--test" },
            description: "Test mode: run patched executable after creation (Windows only). GUI apps launch, CLI apps capture output.");

        rootCommand.AddArgument(exeArg);
        rootCommand.AddOption(methodOption);
        rootCommand.AddOption(addressOption);
        rootCommand.AddOption(outputOption);
        rootCommand.AddOption(sizeOption);
        rootCommand.AddOption(nopOption);
        rootCommand.AddOption(hexOption);
        rootCommand.AddOption(binOption);
        rootCommand.AddOption(listCavesOption);
        rootCommand.AddOption(analyzeOption);
        rootCommand.AddOption(cfgOption);
        rootCommand.AddOption(debugOption);
        rootCommand.AddOption(disasmOption);
        rootCommand.AddOption(testOption);

        rootCommand.SetHandler(async (context) =>
        {
            var exe = context.ParseResult.GetValueForArgument(exeArg);
            var method = context.ParseResult.GetValueForOption(methodOption);
            var address = context.ParseResult.GetValueForOption(addressOption);
            var output = context.ParseResult.GetValueForOption(outputOption);
            var size = context.ParseResult.GetValueForOption(sizeOption);
            var nop = context.ParseResult.GetValueForOption(nopOption);
            var hex = context.ParseResult.GetValueForOption(hexOption);
            var bin = context.ParseResult.GetValueForOption(binOption);
            var listCaves = context.ParseResult.GetValueForOption(listCavesOption);
            var analyze = context.ParseResult.GetValueForOption(analyzeOption);
            var cfg = context.ParseResult.GetValueForOption(cfgOption);
            var debug = context.ParseResult.GetValueForOption(debugOption);
            var disasm = context.ParseResult.GetValueForOption(disasmOption);
            var test = context.ParseResult.GetValueForOption(testOption);

            context.ExitCode = await RunAsync(exe, method, address, output, size, nop, hex, bin,
                                              listCaves, analyze, cfg, debug, disasm, test);
        });

        return await rootCommand.InvokeAsync(args);
    }

    static async Task<int> RunAsync(FileInfo exe, int? method, string? address, string? output,
                                     int size, int nop, string? hex, FileInfo? bin,
                                     bool listCaves, bool analyze, bool cfg, bool debug, string? disasm,
                                     bool test)
    {
        if (!exe.Exists)
        {
            Console.WriteLine($"Error: File not found: {exe.FullName}");
            return 1;
        }

        PeAnalyzer analyzer;
        try
        {
            analyzer = new PeAnalyzer(exe.FullName);
        }
        catch (Exception e)
        {
            Console.WriteLine($"Error loading PE: {e.Message}");
            return 1;
        }

        Console.WriteLine($"Loaded: {exe.Name}");
        Console.WriteLine($"Architecture: {(analyzer.Is64Bit ? "x64 (AMD64)" : "x86 (i386)")}");
        Console.WriteLine($"Image Base: 0x{analyzer.ImageBase:X}");
        Console.WriteLine();

        // Handle --cfg
        if (cfg)
        {
            return HandleCfgInfo(analyzer);
        }

        // Handle --list-caves
        if (listCaves)
        {
            return HandleListCaves(analyzer);
        }

        // Handle --analyze
        if (analyze)
        {
            return HandleAnalyze(analyzer);
        }

        // Handle --disasm
        if (!string.IsNullOrEmpty(disasm))
        {
            return HandleDisasm(analyzer, disasm);
        }

        // Method 3 - In-place insertion
        if (method == 3 || nop > 0 || size > 0 || !string.IsNullOrEmpty(hex) || bin != null)
        {
            return await HandleMethod3Async(analyzer, exe, address, output, size, nop, hex, bin, debug, test);
        }

        // No action specified - show help
        Console.WriteLine("Usage: BinaryScalpel <exe> [options]");
        Console.WriteLine();
        Console.WriteLine("Examples:");
        Console.WriteLine("  # Quick test - insert 480 NOPs at Entry Point");
        Console.WriteLine("  BinaryScalpel input.exe -m 3 -n 480");
        Console.WriteLine();
        Console.WriteLine("  # Insert at specific address with custom output");
        Console.WriteLine("  BinaryScalpel input.exe -m 3 -a 0x1000 -n 16 -o patched.exe");
        Console.WriteLine();
        Console.WriteLine("  # Analysis only (no insertion)");
        Console.WriteLine("  BinaryScalpel input.exe -m 3 -a 0x1000 -s 100");
        Console.WriteLine();
        Console.WriteLine("  # List code caves");
        Console.WriteLine("  BinaryScalpel input.exe --list-caves");
        Console.WriteLine();
        Console.WriteLine("  # Show CFG information");
        Console.WriteLine("  BinaryScalpel input.exe --cfg");
        Console.WriteLine();
        Console.WriteLine("Use --help for more options.");

        return 0;
    }

    static int HandleCfgInfo(PeAnalyzer analyzer)
    {
        var (cfgRefs, cfgInfo) = analyzer.CollectCfgReferences();
        Console.WriteLine("Control Flow Guard (CFG) Information:");
        Console.WriteLine(new string('=', 50));

        if (cfgInfo.Enabled || cfgInfo.Instrumented)
        {
            Console.WriteLine($"CFG Enabled:       {cfgInfo.Enabled}");
            Console.WriteLine($"CFG Instrumented:  {cfgInfo.Instrumented}");
            Console.WriteLine($"Guard Flags:       0x{cfgInfo.GuardFlags:X8}");
            Console.WriteLine();
            Console.WriteLine($"GuardCFFunctionTable:     {cfgInfo.FunctionCount} entries at RVA 0x{cfgInfo.FunctionTableRva:X}");
            Console.WriteLine($"GuardIatEntryTable:       {cfgInfo.IatEntryCount} entries at RVA 0x{cfgInfo.IatEntryTableRva:X}");
            Console.WriteLine($"GuardLongJumpTargetTable: {cfgInfo.LongJmpCount} entries at RVA 0x{cfgInfo.LongJmpTableRva:X}");
            Console.WriteLine($"GuardEHContinuationTable: {cfgInfo.EhContCount} entries at RVA 0x{cfgInfo.EhContTableRva:X}");
        }
        else
        {
            Console.WriteLine("CFG is NOT enabled for this PE");
        }

        return 0;
    }

    static int HandleListCaves(PeAnalyzer analyzer)
    {
        Console.WriteLine("Code Caves Found (sorted by size, largest first):");
        Console.WriteLine(new string('-', 70));

        var caves = analyzer.FindCodeCaves(8);
        int totalSpace = caves.Sum(c => c.Size);

        for (int i = 0; i < caves.Count; i++)
        {
            var cave = caves[i];
            string marker = i == 0 ? " <- LARGEST" : "";
            Console.WriteLine($"  RVA: 0x{cave.Rva:08X} (File: 0x{cave.FileOffset:06X})  Size: {cave.Size,6}  Section: {cave.SectionName}{marker}");
        }

        Console.WriteLine($"\nTotal: {caves.Count} caves");
        if (caves.Count > 0)
        {
            Console.WriteLine($"Largest cave: {caves[0].Size} bytes in {caves[0].SectionName}");
            Console.WriteLine($"Total available space (all caves): {totalSpace} bytes");
        }

        return 0;
    }

    static int HandleAnalyze(PeAnalyzer analyzer)
    {
        Console.WriteLine("Reference Analysis:");
        Console.WriteLine(new string('=', 60));

        var disasm = new IcedDisassembler(analyzer);

        var codeRefs = disasm.CollectCodeReferences();
        var relocRefs = analyzer.CollectRelocationReferences();
        var pdataRefs = analyzer.CollectPdataReferences();
        var unwindRefs = analyzer.CollectUnwindHandlerReferences();
        var exportRefs = analyzer.CollectExportReferences();
        var tlsRefs = analyzer.CollectTlsReferences();
        var (cfgRefs, _) = analyzer.CollectCfgReferences();
        var jumpTableRefs = disasm.CollectJumpTableReferences();

        var allRefs = new Dictionary<string, List<Reference>>
        {
            ["code"] = codeRefs,
            ["relocations"] = relocRefs,
            ["pdata"] = pdataRefs,
            ["unwind_handlers"] = unwindRefs,
            ["exports"] = exportRefs,
            ["tls"] = tlsRefs,
            ["cfg"] = cfgRefs,
            ["jump_tables"] = jumpTableRefs
        };

        foreach (var (category, refs) in allRefs)
        {
            Console.WriteLine($"\n[{category.ToUpper()}] - {refs.Count} references");
            foreach (var r in refs.Take(5))
            {
                var locOffset = analyzer.RvaToOffset(r.LocationRva);
                var targetOffset = analyzer.RvaToOffset(r.TargetRva);
                Console.WriteLine($"  {r.RefType}: 0x{r.LocationRva:X}(0x{locOffset ?? 0:X}) -> 0x{r.TargetRva:X}(0x{targetOffset ?? 0:X})");
            }
            if (refs.Count > 5)
                Console.WriteLine($"  ... and {refs.Count - 5} more");
        }

        return 0;
    }

    static int HandleDisasm(PeAnalyzer analyzer, string disasmArg)
    {
        try
        {
            var parts = disasmArg.Split(':');
            uint rva = Convert.ToUInt32(parts[0], 16);
            int disasmSize = parts.Length > 1 ? int.Parse(parts[1]) : 32;

            var offset = analyzer.RvaToOffset(rva);
            if (offset == null)
            {
                Console.WriteLine($"Cannot resolve RVA 0x{rva:X}");
                return 1;
            }

            var code = analyzer.ReadAtRva(rva, disasmSize);
            if (code == null)
            {
                Console.WriteLine($"Cannot read bytes at RVA 0x{rva:X}");
                return 1;
            }

            Console.WriteLine($"Disassembly at RVA 0x{rva:X} (File: 0x{offset.Value:X}):");
            Console.WriteLine(new string('-', 40));

            var codeReader = new Iced.Intel.ByteArrayCodeReader(code);
            var decoder = Iced.Intel.Decoder.Create(64, codeReader);
            decoder.IP = rva;

            while (decoder.IP < rva + (uint)disasmSize)
            {
                var insn = decoder.Decode();
                if (insn.IsInvalid)
                    break;

                Console.WriteLine($"0x{insn.IP:X}: {insn}");
            }

            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine($"Invalid disasm format. Use RVA:SIZE (e.g., 0x1000:32). Error: {e.Message}");
            return 1;
        }
    }

    static async Task<int> HandleMethod3Async(PeAnalyzer analyzer, FileInfo exe, string? address,
                                               string? output, int size, int nop, string? hex, FileInfo? bin, bool debug, bool test)
    {
        // Determine insertion address
        uint hookRva;
        if (!string.IsNullOrEmpty(address))
        {
            try
            {
                hookRva = Convert.ToUInt32(address, 16);
            }
            catch
            {
                Console.WriteLine($"Invalid address format: {address}");
                return 1;
            }
        }
        else
        {
            hookRva = analyzer.GetEntryPointRva();
            Console.WriteLine($"No address specified, using Entry Point: 0x{hookRva:X}");
        }

        // Determine payload
        byte[]? payload = null;
        if (nop > 0)
        {
            payload = new byte[nop];
            Array.Fill(payload, (byte)0x90);  // NOP
            Console.WriteLine($"Test mode: generating {nop} NOP bytes");
        }
        else if (bin != null && bin.Exists)
        {
            payload = await File.ReadAllBytesAsync(bin.FullName);
            Console.WriteLine($"Loaded payload from {bin.Name}: {payload.Length} bytes");
        }
        else if (!string.IsNullOrEmpty(hex))
        {
            payload = Convert.FromHexString(hex.Replace(" ", ""));
            Console.WriteLine($"Hex payload: {payload.Length} bytes");
        }

        // Determine size for analysis
        int insertionSize = payload?.Length ?? size;
        if (insertionSize <= 0)
        {
            Console.WriteLine("Error: --size or payload (-n, -x, -b) required for method 3");
            return 1;
        }

        var hookOffset = analyzer.RvaToOffset(hookRva);
        Console.WriteLine($"Method 3: In-Place Byte Insertion");
        Console.WriteLine($"Insertion Point: RVA 0x{hookRva:X} (File: 0x{hookOffset ?? 0:X})");
        Console.WriteLine($"Insertion size: {insertionSize} bytes");
        Console.WriteLine();

        // Perform impact analysis
        var impactAnalyzer = new ImpactAnalyzer(analyzer);
        ImpactAnalysis analysis;

        try
        {
            analysis = impactAnalyzer.Analyze(hookRva, insertionSize, debug);
        }
        catch (Exception e)
        {
            Console.WriteLine($"Error during analysis: {e.Message}");
            return 1;
        }

        // Print analysis report
        PrintImpactReport(analysis, analyzer);

        // If payload provided and feasible, perform insertion
        if (payload != null)
        {
            // Generate output filename
            string outputPath;
            if (!string.IsNullOrEmpty(output))
            {
                outputPath = output;
            }
            else
            {
                string baseName = Path.GetFileNameWithoutExtension(exe.Name);
                string ext = exe.Extension;
                outputPath = $"{baseName}_0x{hookRva:X}_{insertionSize}bytes{ext}";
                Console.WriteLine($"Output file: {outputPath}");
            }

            if (!analysis.IsFeasible)
            {
                Console.WriteLine(new string('=', 70));
                Console.WriteLine("CANNOT PERFORM INSERTION");
                Console.WriteLine(new string('=', 70));
                Console.WriteLine("The insertion is not feasible for the reasons listed above.");
                return 1;
            }

            Console.WriteLine(new string('=', 70));
            Console.WriteLine("PERFORMING IN-PLACE INSERTION");
            Console.WriteLine(new string('=', 70));
            Console.WriteLine();

            var inserter = new InPlaceInserter(analyzer);
            byte[] result;
            bool isNopTestMode = nop > 0;

            try
            {
                result = inserter.Insert(hookRva, payload, analysis, isNopTestMode);
            }
            catch (Exception e)
            {
                Console.WriteLine($"Error during insertion: {e.Message}");
                return 1;
            }

            await File.WriteAllBytesAsync(outputPath, result);

            Console.WriteLine();
            Console.WriteLine($"Successfully wrote patched file: {outputPath}");
            Console.WriteLine();
            Console.WriteLine("IMPORTANT: Test the patched file thoroughly before using in production!");

            // Test mode: run the patched executable if requested
            if (test && isNopTestMode)
            {
                Console.WriteLine();
                return await TestPatchedExecutable(outputPath, analyzer);
            }
        }
        else if (size > 0)
        {
            Console.WriteLine();
            Console.WriteLine("To perform the actual insertion, provide payload (-n, -x, or -b)");
        }

        return 0;
    }

    /// <summary>
    /// Test the patched executable by running it.
    /// For GUI apps: launches and waits briefly to check for crashes.
    /// For Console apps: captures and displays output.
    /// </summary>
    static async Task<int> TestPatchedExecutable(string exePath, PeAnalyzer analyzer)
    {
        // Check if running on Windows
        if (!OperatingSystem.IsWindows())
        {
            Console.WriteLine("[TEST] Skipping test execution - not running on Windows.");
            Console.WriteLine("[TEST] Please copy the patched file to a Windows system to test.");
            return 0;
        }

        // Determine if GUI or Console based on PE subsystem
        bool isGuiApp = analyzer.IsGuiApplication();
        string appType = isGuiApp ? "GUI" : "Console/CLI";

        Console.WriteLine($"[TEST] Detected {appType} application");
        Console.WriteLine($"[TEST] Launching patched executable: {exePath}");
        Console.WriteLine();

        try
        {
            var startInfo = new System.Diagnostics.ProcessStartInfo
            {
                FileName = exePath,
                UseShellExecute = false,
                CreateNoWindow = !isGuiApp,
                RedirectStandardOutput = !isGuiApp,
                RedirectStandardError = !isGuiApp,
            };

            using var process = System.Diagnostics.Process.Start(startInfo);
            if (process == null)
            {
                Console.WriteLine("[TEST] ERROR: Failed to start process");
                return 1;
            }

            if (isGuiApp)
            {
                // For GUI apps, wait briefly to check for immediate crashes
                Console.WriteLine("[TEST] GUI app launched. Waiting 3 seconds to check for crashes...");
                bool exited = process.WaitForExit(3000);

                if (exited)
                {
                    if (process.ExitCode != 0)
                    {
                        Console.WriteLine($"[TEST] FAILED: GUI app exited with code {process.ExitCode}");
                        return 1;
                    }
                    else
                    {
                        Console.WriteLine($"[TEST] GUI app exited normally (code 0)");
                    }
                }
                else
                {
                    Console.WriteLine("[TEST] SUCCESS: GUI app is running (no immediate crash)");
                    Console.WriteLine("[TEST] You can close the application manually to continue.");

                    // Wait for user to close the app (with timeout)
                    Console.WriteLine("[TEST] Waiting up to 60 seconds for app to close...");
                    if (!process.WaitForExit(60000))
                    {
                        Console.WriteLine("[TEST] Timeout - killing process");
                        process.Kill();
                    }
                    else
                    {
                        Console.WriteLine($"[TEST] App closed with exit code: {process.ExitCode}");
                    }
                }
            }
            else
            {
                // For Console apps, capture output
                Console.WriteLine("[TEST] Capturing console output...");
                Console.WriteLine(new string('-', 50));

                // Read output asynchronously
                var outputTask = process.StandardOutput.ReadToEndAsync();
                var errorTask = process.StandardError.ReadToEndAsync();

                // Wait for process with timeout
                bool exited = process.WaitForExit(30000);

                var stdout = await outputTask;
                var stderr = await errorTask;

                if (!string.IsNullOrWhiteSpace(stdout))
                {
                    Console.WriteLine("[STDOUT]:");
                    // Limit output to first 2000 chars
                    if (stdout.Length > 2000)
                        Console.WriteLine(stdout.Substring(0, 2000) + "\n... (truncated)");
                    else
                        Console.WriteLine(stdout);
                }

                if (!string.IsNullOrWhiteSpace(stderr))
                {
                    Console.WriteLine("[STDERR]:");
                    if (stderr.Length > 2000)
                        Console.WriteLine(stderr.Substring(0, 2000) + "\n... (truncated)");
                    else
                        Console.WriteLine(stderr);
                }

                Console.WriteLine(new string('-', 50));

                if (!exited)
                {
                    Console.WriteLine("[TEST] WARNING: Process did not exit within 30 seconds, killing...");
                    process.Kill();
                }

                Console.WriteLine($"[TEST] Exit code: {process.ExitCode}");

                if (process.ExitCode == 0 || process.ExitCode == 1)  // Many CLI tools exit with 0 or 1
                {
                    Console.WriteLine("[TEST] SUCCESS: Console app ran without crashing");
                }
                else if (process.ExitCode == -1073741819)  // 0xC0000005 - Access Violation
                {
                    Console.WriteLine("[TEST] FAILED: Access Violation (0xC0000005)");
                    return 1;
                }
                else if (process.ExitCode < 0)
                {
                    Console.WriteLine($"[TEST] WARNING: Abnormal exit code (0x{process.ExitCode:X})");
                }
            }

            return 0;
        }
        catch (Exception e)
        {
            Console.WriteLine($"[TEST] ERROR: {e.Message}");
            return 1;
        }
    }

    static void PrintImpactReport(ImpactAnalysis analysis, PeAnalyzer analyzer)
    {
        var text = analyzer.GetTextSection();

        Console.WriteLine(new string('=', 70));
        Console.WriteLine("PE BYTE INSERTION IMPACT ANALYSIS (Method 3)");
        Console.WriteLine(new string('=', 70));
        Console.WriteLine();

        if (text != null)
        {
            Console.WriteLine($".text Section Info:");
            Console.WriteLine($"  RVA:          0x{text.Rva:08X}");
            Console.WriteLine($"  VirtualSize:  0x{text.VirtualSize:X} ({text.VirtualSize} bytes)");
            Console.WriteLine($"  RawSize:      0x{text.RawSize:X} ({text.RawSize} bytes)");
            Console.WriteLine($"  RawOffset:    0x{text.RawOffset:X}");
            Console.WriteLine();
        }

        var insertionOffset = analyzer.RvaToOffset(analysis.InsertionRva);
        var affectedEndOffset = analyzer.RvaToOffset(analysis.AffectedRangeEnd);

        Console.WriteLine($"Insertion Point:     RVA 0x{analysis.InsertionRva:X} (File: 0x{insertionOffset ?? 0:X})");
        Console.WriteLine($"Insertion Size:      {analysis.InsertionSize} bytes");
        Console.WriteLine($"Affected Range:      RVA 0x{analysis.AffectedRangeStart:X} - 0x{analysis.AffectedRangeEnd:X}");
        Console.WriteLine();

        Console.WriteLine($"Padding Analysis:");
        Console.WriteLine($"  Total Available:   {analysis.AvailablePadding} bytes (0x{analysis.AvailablePadding:X})");
        Console.WriteLine($"  Padding Regions:   {analysis.PaddingRegions.Count}");
        Console.WriteLine($"  Trailing Padding:  {analysis.TrailingPadding} bytes");
        Console.WriteLine();

        Console.WriteLine($"Section Expansion:   {(analysis.NeedsSectionExpansion ? "REQUIRED" : "Not needed")}");
        Console.WriteLine();

        Console.WriteLine(new string('-', 70));
        Console.WriteLine("SHIFT STRATEGY");
        Console.WriteLine(new string('-', 70));

        if (analysis.ShiftZones.Count > 0)
        {
            if (analysis.UseSegmentedAbsorption)
            {
                Console.WriteLine($"\nSEGMENTED ABSORPTION ({analysis.ShiftZones.Count} zones)");
                Console.WriteLine("   Function-internal padding can absorb all inserted bytes.");
            }
            else
            {
                Console.WriteLine($"\nSIMPLE WHOLE-SHIFT");
                Console.WriteLine("   Function-internal padding insufficient - shifting to .text end.");
            }

            Console.WriteLine("\n  Shift Zones:");
            for (int i = 0; i < analysis.ShiftZones.Count; i++)
            {
                var zone = analysis.ShiftZones[i];
                Console.WriteLine($"    Zone {i + 1}: 0x{zone.StartRva:X} - 0x{zone.EndRva:X}");
                Console.WriteLine($"            Shift: {zone.ShiftAmount} bytes -> absorbed by {zone.AbsorbingPaddingSize} bytes at 0x{zone.AbsorbingPaddingRva:X}");
            }
        }
        Console.WriteLine();

        Console.WriteLine(new string('-', 70));
        Console.WriteLine("REFERENCES REQUIRING MODIFICATION");
        Console.WriteLine(new string('-', 70));

        Console.WriteLine($"\n[Relative Code References: {analysis.RelativeRefs.Count}]");
        var groupedRelative = analysis.RelativeRefs.GroupBy(r => r.RefType);
        foreach (var group in groupedRelative)
            Console.WriteLine($"  {group.Key}: {group.Count()}");

        Console.WriteLine($"\n[RIP-Relative References: {analysis.RipRelativeRefs.Count}]");
        Console.WriteLine($"\n[Absolute References (Relocations): {analysis.AbsoluteRefs.Count}]");
        Console.WriteLine($"\n[Metadata Table References: {analysis.MetadataRefs.Count}]");

        var groupedMetadata = analysis.MetadataRefs.GroupBy(r => r.RefType);
        foreach (var group in groupedMetadata)
            Console.WriteLine($"  {group.Key}: {group.Count()}");

        if (analysis.JumpTableRefs.Count > 0)
            Console.WriteLine($"\n[Jump Table/Pointer References: {analysis.JumpTableRefs.Count}]");

        if (analysis.CfgRefs.Count > 0)
            Console.WriteLine($"\n[CFG References: {analysis.CfgRefs.Count}]");

        Console.WriteLine();
        Console.WriteLine(new string('-', 70));
        Console.WriteLine("SUMMARY");
        Console.WriteLine(new string('-', 70));

        int totalRefs = analysis.RelativeRefs.Count + analysis.RipRelativeRefs.Count +
                        analysis.AbsoluteRefs.Count + analysis.MetadataRefs.Count +
                        analysis.CfgRefs.Count + analysis.JumpTableRefs.Count;

        Console.WriteLine($"Total references to fix: {totalRefs}");
        Console.WriteLine($"Total bytes to insert:   {analysis.InsertionSize}");

        Console.WriteLine();
        Console.WriteLine(new string('-', 70));
        Console.WriteLine("FEASIBILITY VERDICT");
        Console.WriteLine(new string('-', 70));

        if (analysis.IsFeasible)
        {
            Console.WriteLine("\nMETHOD 3 INSERTION IS FEASIBLE");
            Console.WriteLine("   Padding available is sufficient to absorb the insertion.");
            Console.WriteLine("   Use -o <output.exe> to perform the actual insertion.");
        }
        else
        {
            Console.WriteLine("\nMETHOD 3 INSERTION IS NOT FEASIBLE");
            foreach (var reason in analysis.BlockingReasons)
                Console.WriteLine($"   - {reason}");
        }

        Console.WriteLine();
    }
}
