using System.Diagnostics;
using System.Security.Cryptography;
using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Services;
using BinaryScalpel.Desktop.ViewModels;

internal static class QolChecks
{
    public static async Task Run(string sample, string directory)
    {
        directory = Path.GetFullPath(directory); Directory.CreateDirectory(directory);
        int checks = 0;
        void Check(bool value, string message) { if (!value) throw new Exception(message); checks++; }
        void Reject(Action action, string message)
        { try { action(); } catch (InvalidOperationException) { checks++; return; } throw new Exception(message); }
        byte[] code = Enumerable.Repeat((byte)0xCC, 256).ToArray();
        new byte[] { 0x48, 0x8B, 0x05, 0x79, 0, 0, 0, 0xC3 }.CopyTo(code, 0);
        string fixture = Path.Combine(directory, "fixture.exe");
        File.WriteAllBytes(fixture, RegressionChecks.Fixture(code));
        var doc = WorkbenchService.Open(fixture);
        var progress = new Progress<string>();
        foreach (var method in new[] { InsertionMethod.NewSection, InsertionMethod.CodeCave })
        {
            byte[] payload = [0x90, 0x90, 0x90];
            var edit = PlacementService.Prepare(doc, method, payload, "test", progress, CancellationToken.None);
            byte[] output = edit.Output!; var pe = new PeAnalyzer(output);
            int offset = (int)pe.RvaToOffset(edit.Trampoline!.PayloadRva)!;
            Check(output.AsSpan(offset, 3).SequenceEqual(payload), $"{method}: payload placement");
            Check(output[offset + 3] == 0xE9 && (long)edit.Trampoline!.PayloadRva + 8 + BitConverter.ToInt32(output, offset + 4) == 0x1007,
                $"{method}: return branch target");
            Check(output[0x200] == 0xE9 && output[0x205] == 0x90 && output[0x206] == 0x90 && pe.GetEntryPointRva() == 0x1000, $"{method}: hook JMP/NOP or unchanged PE entry missing");
            Check(pe.Sections.Count == doc.Analyzer.Sections.Count + (method == InsertionMethod.NewSection ? 1 : 0), $"{method}: section count");
            Check(WorkbenchService.Disassemble(doc, edit.Trampoline!.PayloadRva, output)[0].Mnemonic == "nop", $"{method}: preview mapping");
            await WorkbenchService.ExportAsync(edit, Path.Combine(directory, method + ".exe"));
        }
        Check(Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(fixture))) == doc.Sha256, "Source was modified");
        byte[] noHeader = RegressionChecks.Fixture(code); noHeader[0x1B0] = 1;
        var noHeaderDoc = new BinaryDocument("fixture", new PeAnalyzer(noHeader), "", "", []);
        Reject(() => PlacementService.Prepare(noHeaderDoc, InsertionMethod.NewSection, [0x90], "test", progress, default), "Nonempty header slot accepted");
        Reject(() => PlacementService.Prepare(doc, InsertionMethod.CodeCave, new byte[1024], "test", progress, default), "Insufficient cave accepted");
        byte[] dirty = RegressionChecks.Fixture(Enumerable.Repeat((byte)0x90, 256).ToArray()); Array.Fill(dirty, (byte)0x41, 0x300, 256);
        Reject(() => PlacementService.Prepare(new("fixture", new PeAnalyzer(dirty), "", "", []), InsertionMethod.CodeCave, [0x90], "test", progress, default), "Non-padding raw tail accepted");
        byte[] overlay = RegressionChecks.Fixture(code).Concat(new byte[] { 1, 2, 3, 4, 5 }).ToArray();
        var overlayDoc = new BinaryDocument("fixture", new PeAnalyzer(overlay), "", "", []);
        var overlayEdit = PlacementService.Prepare(overlayDoc, InsertionMethod.NewSection, [0x90], "test", progress, default);
        Check(overlayEdit.Output!.AsSpan(0x600, 5).SequenceEqual(overlay.AsSpan(0x400)), "Overlay did not follow the new section");
        var named = PlacementService.Prepare(doc, InsertionMethod.NewSection, [0x90], "test", progress, default, ".patch");
        Check(new PeAnalyzer(named.Output!).GetSection(".patch") is not null && named.Report.Contains("Section: .patch"), "Custom section name did not reach the output/report");
        Reject(() => PlacementService.Prepare(doc, InsertionMethod.NewSection, [0x90], "test", progress, default, ".text"), "Duplicate section name accepted");
        Reject(() => PlacementService.Prepare(doc, InsertionMethod.NewSection, [0x90], "test", progress, default, "123456789"), "Long section name accepted");
        Reject(() => PlacementService.Prepare(doc, InsertionMethod.NewSection, [0x90], "test", progress, default, "中文"), "Non-ASCII section name accepted");
        byte[] multiple = RegressionChecks.Fixture(code); multiple[0x350] = 0x41;
        var multiDoc = new BinaryDocument("fixture", new PeAnalyzer(multiple), "", "", []);
        var candidates = PlacementService.FindCaves(multiDoc, 16, default);
        Check(candidates.Count >= 2 && candidates.All(c => multiDoc.Analyzer.RawData.AsSpan((int)c.Offset, c.Capacity).ToArray().All(b => b is 0 or 0xCC)), "Cave capacity includes non-padding bytes");
        var chosen = candidates[^1];
        var chosenEdit = PlacementService.Prepare(multiDoc, InsertionMethod.CodeCave, new byte[16], "test", progress, default, caveRva: chosen.Rva);
        Check(chosenEdit.Trampoline!.Rva == chosen.Rva && chosenEdit.Placement == chosen && chosenEdit.CaveCandidates.Count == candidates.Count, "Explicit cave selection ignored");
        Reject(() => PlacementService.Prepare(multiDoc, InsertionMethod.CodeCave, new byte[chosen.Capacity], "test", progress, default, caveRva: chosen.Rva), "Stale or undersized cave silently replaced");

        var vm = new WorkbenchViewModel(); await vm.OpenAsync(fixture); vm.Method = 1; await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.PlanTitle == "New section" && vm.PreviewInstructions.Count > 0, "New section view model integration");
        vm.SectionName = ".custom"; Check(!vm.CanExport, "Section name change retained an old preview");
        await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.Metric1 == ".custom" && vm.Metric3Label == "RAW ALLOCATION" && vm.PlacementFacts.Count > 0 && vm.ImageEntryDisplay == vm.EntryPoint, "Method 1 metrics did not reflect placement");
        vm.Method = 2; Check(!vm.CanExport && !vm.HasPreview, "Method change retained stale preview");
        await vm.AnalyzeAsync(); Check(vm.CanExport && vm.PlanTitle == "Code cave", "Cave view model integration");
        await vm.FindCavesAsync(); Check(vm.CaveOptions.Count > 1 && !vm.CanExport, "Cave discovery did not invalidate preview/populate candidates");
        vm.SelectedCave = vm.CaveOptions[1]; uint selectedRva = vm.SelectedCaveRva!.Value;
        await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.Edit!.Trampoline!.Rva == selectedRva && vm.Metric1Label == "CANDIDATES" && vm.Metric4Label == "REMAINING", "Method 2 selection/metrics not reflected");
        vm.NopCount = "17"; Check(vm.SelectedCaveRva is null && vm.CaveOptions.Count == 1 && !vm.CanExport, "Payload change retained stale candidates");
        vm.AssemblySource = "nop"; vm.PayloadKind = 3; await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.Edit!.Payload.AsSpan().SequenceEqual(new byte[] { 0x90 }), "Assembly view model integration");
        vm.AssemblySource = "nop\nnop"; Check(!vm.CanExport, "Source edit retained compiled payload");
        vm.AssemblySource = "mov rax, totally_missing"; await vm.AnalyzeAsync(); Check(!vm.CanExport && vm.HasError && vm.Error.Contains("editor.asm"), "Assembler errors were not surfaced: " + vm.Error);

        var real = WorkbenchService.Open(sample);
        byte[] aligned = await PicAssembler.AssembleAsync(real, PicAssembler.Template(real, false), real.Analyzer.GetEntryPointRva(), default);
        Check(aligned.Length > 100 && aligned[0] == 0x9C && aligned[^1] == 0x9D, "Aligned template did not save/restore flags");
        byte[] message = await PicAssembler.AssembleAsync(real, PicAssembler.Template(real, true), real.Analyzer.GetEntryPointRva(), default);
        Check(message.AsSpan().IndexOf("Hello from BinaryScalpel"u8) >= 0, "MessageBox template did not compile");
        var realNew = PlacementService.Prepare(real, InsertionMethod.NewSection, aligned, "PIC", progress, default);
        Check(realNew.Output is not null, "Real sample new section failed");
        File.WriteAllText(Path.Combine(directory, "messagebox-template.asm"), PicAssembler.Template(real, true));

        // A self-owned native fixture exits with 42. Exercise actual loader/continuation behavior.
        string runnable = Path.Combine(directory, "runtime-fixture.exe"); File.WriteAllBytes(runnable, RuntimeFixture());
        var runtimeDoc = WorkbenchService.Open(runnable);
        async Task<int> Execute(string path)
        {
            using var process = Process.Start(new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = true })!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await process.WaitForExitAsync(timeout.Token); } catch { if (!process.HasExited) process.Kill(true); throw; }
            return process.ExitCode;
        }
        Check(await Execute(runnable) == 42, "Original runtime fixture did not exit with 42");
        foreach (var method in new[] { InsertionMethod.InPlace, InsertionMethod.NewSection, InsertionMethod.CodeCave })
        {
            var assembly = await PicAssembler.CompileForEditAsync(runtimeDoc, PicAssembler.Template(runtimeDoc, false), method, 0x1000, default);
            var edit = method == InsertionMethod.InPlace ? WorkbenchService.Analyze(runtimeDoc, 0x1000, assembly.Bytes, "PIC", progress, default) :
                PlacementService.Prepare(runtimeDoc, method, assembly.Bytes, "PIC", progress, default);
            string output = Path.Combine(directory, $"runtime-{method}.exe"); await WorkbenchService.ExportAsync(edit, output);
            Check(await Execute(output) == 42, $"{method}: runtime continuation failed");
            // Exercise the same loader/IAT resolution used by the MessageBox template, without displaying a dialog.
            string apiSource = PicAssembler.Template(runtimeDoc, false).Replace("    nop\n", """
    lea rcx, [rel dll_name]
    mov r11d, IAT_LoadLibraryA
    call [rbx+r11]
    test rax, rax
    jz api_fail
    mov rcx, rax
    lea rdx, [rel api_name]
    mov r11d, IAT_GetProcAddress
    call [rbx+r11]
    test rax, rax
    jz api_fail
    call rax
    test eax, eax
    jnz restore_state
api_fail:
    mov ecx, 90
    mov r11d, IAT_ExitProcess
    call [rbx+r11]

""") + "    jmp data_end\ndll_name: db 'kernel32.dll', 0\napi_name: db 'GetCurrentProcessId', 0\ndata_end:\n";
            var apiAssembly = await PicAssembler.CompileForEditAsync(runtimeDoc, apiSource, method, 0x1000, default);
            var apiEdit = method == InsertionMethod.InPlace ? WorkbenchService.Analyze(runtimeDoc, 0x1000, apiAssembly.Bytes, "PIC API", progress, default) :
                PlacementService.Prepare(runtimeDoc, method, apiAssembly.Bytes, "PIC API", progress, default);
            string apiOutput = Path.Combine(directory, $"runtime-api-{method}.exe"); await WorkbenchService.ExportAsync(apiEdit, apiOutput);
            Check(await Execute(apiOutput) == 42, $"{method}: runtime API resolution/continuation failed");
        }
        Console.WriteLine($"PASS {checks} QOL checks: placement, return branches, preview mapping, rejection cases, overlays, invalidation, NASM diagnostics, templates and actual execution of all three methods.");
    }

    internal static byte[] RuntimeFixture()
    {
        byte[] code = Enumerable.Repeat((byte)0xCC, 256).ToArray();
        // sub rsp, 40; mov ecx, 42; call [rel ExitProcess IAT]
        new byte[] { 0x48,0x83,0xEC,0x28,0xB9,42,0,0,0,0xFF,0x15,0x51,0x10,0,0 }.CopyTo(code, 0);
        byte[] data = RegressionChecks.Fixture(code, new byte[256]);
        void W32(int at, uint value) => BitConverter.GetBytes(value).CopyTo(data, at);
        void W64(int at, ulong value) => BitConverter.GetBytes(value).CopyTo(data, at);
        BitConverter.GetBytes((ushort)6).CopyTo(data, 0x98 + 48); // subsystem version
        W64(0x98 + 72, 0x100000); W64(0x98 + 80, 0x1000);
        W64(0x98 + 88, 0x100000); W64(0x98 + 96, 0x1000);
        W32(0x98 + 112 + 8, 0x2000); W32(0x98 + 112 + 12, 40);
        W32(0x400, 0x2040); W32(0x40C, 0x2090); W32(0x410, 0x2060);
        W64(0x440, 0x20A0); W64(0x448, 0x20B0); W64(0x450, 0x20D0);
        W64(0x460, 0x20A0); W64(0x468, 0x20B0); W64(0x470, 0x20D0);
        System.Text.Encoding.ASCII.GetBytes("kernel32.dll\0").CopyTo(data, 0x490);
        System.Text.Encoding.ASCII.GetBytes("ExitProcess\0").CopyTo(data, 0x4A2);
        System.Text.Encoding.ASCII.GetBytes("LoadLibraryA\0").CopyTo(data, 0x4B2);
        System.Text.Encoding.ASCII.GetBytes("GetProcAddress\0").CopyTo(data, 0x4D2);
        return data;
    }
}
