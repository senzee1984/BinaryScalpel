using System.Diagnostics;
using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Services;
using BinaryScalpel.Desktop.ViewModels;
using Iced.Intel;

internal static class TrampolineChecks
{
    public static async Task Run(string directory)
    {
        Directory.CreateDirectory(directory);
        int checks = 0;
        void Check(bool condition, string message) { if (!condition) throw new Exception(message); checks++; }
        void Reject(Action action, string message)
        { try { action(); } catch (InvalidOperationException) { checks++; return; } throw new Exception(message); }
        var progress = new Progress<string>();
        byte[] code = Enumerable.Repeat((byte)0x90, 256).ToArray();
        // 7-byte MOV at a non-entry site; operand points to .rdata at RVA 0x2000.
        new byte[] { 0x48, 0x8B, 0x05, 0xE9, 0x0F, 0, 0, 0xC3 }.CopyTo(code, 0x10);
        Array.Fill(code, (byte)0xCC, 0x18, code.Length - 0x18);
        string source = Path.Combine(directory, "rip-source.exe");
        File.WriteAllBytes(source, RegressionChecks.Fixture(code, new byte[256]));
        var doc = WorkbenchService.Open(source);
        foreach (var method in new[] { InsertionMethod.NewSection, InsertionMethod.CodeCave })
        {
            var edit = PlacementService.Prepare(doc, method, Enumerable.Repeat((byte)0x90, 16).ToArray(), "NOP", progress, default, hookRva: 0x1010);
            var t = edit.Trampoline!; var image = new PeAnalyzer(edit.Output!);
            Check(t.Hook.OverwriteSize == 7 && t.RequiredSpace == 28 && t.TotalFootprint == 35, "7+16+5 detached / 7+28 total accounting");
            Check(image.GetEntryPointRva() == 0x1000 && edit.Output![0x210] == 0xE9 && edit.Output[0x215] == 0x90 && edit.Output[0x216] == 0x90, "Non-entry hook or original PE entry changed");
            Check((long)0x1015 + BitConverter.ToInt32(edit.Output!, 0x211) == t.Rva, "Outgoing hook branch target");
            var restored = Iced.Intel.Decoder.Create(64, new ByteArrayCodeReader(t.RestoredBytes)); restored.IP = t.Rva;
            Check(restored.Decode().IPRelativeMemoryAddress == 0x2000, "Restored RIP operand target changed");
            int backOffset = (int)edit.Placement!.Offset + t.RequiredSpace - 5;
            Check((long)t.Rva + t.RequiredSpace + BitConverter.ToInt32(edit.Output!, backOffset + 1) == 0x1017, "Return does not resume after complete overwritten instructions");
            var compiled = await PicAssembler.CompileForEditAsync(doc, "lea rax, [rel $$]\n", method, 0x1010, default);
            var assembledEdit = PlacementService.Prepare(doc, method, compiled.Bytes, "PIC", progress, default, hookRva: 0x1010);
            Check(compiled.Rva == assembledEdit.Trampoline!.PayloadRva, "Assembler origin is not after the restored instructions");
            Check(compiled.Rva != assembledEdit.Placement!.Rva, "Payload and trampoline starts were conflated");
        }
        Reject(() => TrampolineService.ReadHook(doc, 0x1011, default), "Split instruction accepted");
        Reject(() => TrampolineService.Jump(0x1000, 0x90000000), "Out-of-range rel32 accepted");
        byte[] shortCode = (byte[])code.Clone(); shortCode[0x10] = 0x75; shortCode[0x11] = 0x10;
        var shortDoc = new BinaryDocument("fixture", new PeAnalyzer(RegressionChecks.Fixture(shortCode)), "", "", []);
        Reject(() => PlacementService.Prepare(shortDoc, InsertionMethod.NewSection, [0x90], "test", progress, default, hookRva: 0x1010), "Prototype's rel8 rejection was lost");
        // Prefixes must not make the rel32 immediate offset incorrect.
        var prefixed = new HookSite(0x1000, 0, [0x2E, 0xE8, 0xFA, 0x00, 0x00, 0x00]);
        byte[] relocated = TrampolineService.Relocate(prefixed, 0x4000);
        Check(0x4006L + BitConverter.ToInt32(relocated, 2) == 0x1100, "Prefixed rel32 call was not relocated");
        var conditional = new HookSite(0x1000, 0, [0x0F, 0x85, 0xFA, 0x00, 0x00, 0x00]);
        Check(0x4006L + BitConverter.ToInt32(TrampolineService.Relocate(conditional, 0x4000), 2) == 0x1100, "Near conditional branch target changed");

        // Explicitly select a data cave: the prototype adds EXECUTE, retaining other flags.
        var dataCave = PlacementService.FindCaves(doc, 16, default, 0x1010).First(c => c.Section == ".rdata");
        var caveEdit = PlacementService.Prepare(doc, InsertionMethod.CodeCave, new byte[16], "test", progress, default, caveRva: dataCave.Rva, hookRva: 0x1010);
        Check(new PeAnalyzer(caveEdit.Output!).GetSection(".rdata")!.Characteristics == (doc.Analyzer.GetSection(".rdata")!.Characteristics | 0x20000000), "Data cave execute permission not applied");
        Check(caveEdit.Report.Contains("restored + 16 payload + 5") && caveEdit.Report.Contains("unchanged"), "Report omitted trampoline accounting/entry behavior");

        // Preserve and move an overlay and its file-based Security directory as Python does.
        byte[] overlay = RegressionChecks.Fixture(code).Concat(new byte[32]).ToArray();
        BitConverter.GetBytes(0x400u).CopyTo(overlay, 0x98 + 112 + 32);
        BitConverter.GetBytes(32u).CopyTo(overlay, 0x98 + 112 + 36);
        overlay[0x408] = 0x5A;
        var overlayDoc = new BinaryDocument("fixture", new PeAnalyzer(overlay), "", "", []);
        var overlayEdit = PlacementService.Prepare(overlayDoc, InsertionMethod.NewSection, [0x90], "test", progress, default, hookRva: 0x1010);
        Check(overlayEdit.Output![0x608] == 0x5A && BitConverter.ToUInt32(overlayEdit.Output, 0x98 + 112 + 32) == 0x600, "Overlay / certificate offset not moved consistently");

        var vm = new WorkbenchViewModel(); await vm.OpenAsync(source); vm.Address = "0x1010"; vm.Method = 1; await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.Edit!.Trampoline!.Hook.Rva == 0x1010 && vm.PreviewInstructions[0].Mnemonic == "jmp" && vm.TrampolineInstructions[0].Mnemonic == "mov", "GUI non-entry hook and two preview regions");
        vm.Address = "0x1000"; Check(!vm.CanExport && vm.TrampolineInstructions.Count == 0, "Hook change retained a stale trampoline");

        async Task<int> Execute(string path)
        {
            using var process = Process.Start(new ProcessStartInfo(Path.GetFullPath(path)) { UseShellExecute = false, CreateNoWindow = true })!;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try { await process.WaitForExitAsync(timeout.Token); } catch { if (!process.HasExited) process.Kill(true); throw; }
            return process.ExitCode;
        }
        // If payload ran BEFORE restored MOV ECX,42, the result would be 42, not 43.
        foreach (string variant in new[] { "mov", "rip", "call" })
        {
            byte[] runtime = QolChecks.RuntimeFixture();
            if (variant == "rip")
            {
                new byte[] { 0x8B,0x0D,0xE6,0x10,0,0, 0xFF,0x15,0x50,0x10,0,0 }.CopyTo(runtime, 0x204);
                BitConverter.GetBytes(42).CopyTo(runtime, 0x4F0);
            }
            if (variant == "call")
            {
                new byte[] { 0xE8,0x77,0,0,0 }.CopyTo(runtime, 0x204);
                new byte[] { 0xB9,42,0,0,0,0xC3 }.CopyTo(runtime, 0x280);
            }
            string path = Path.Combine(directory, $"runtime-{variant}.exe"); File.WriteAllBytes(path, runtime);
            Check(await Execute(path) == 42, $"Original {variant} runtime fixture");
            var runtimeDoc = WorkbenchService.Open(path);
            foreach (var method in new[] { InsertionMethod.NewSection, InsertionMethod.CodeCave })
            {
                var edit = PlacementService.Prepare(runtimeDoc, method, [0x83,0xC1,0x01], "inc ecx", progress, default, hookRva: 0x1004);
                string output = Path.Combine(directory, $"runtime-{variant}-{method}.exe");
                await WorkbenchService.ExportAsync(edit, output);
                Check(await Execute(output) == 43, $"{variant}/{method}: restored-before-payload ordering or non-entry continuation failed");
            }
        }
        Console.WriteLine($"PASS {checks} trampoline checks: non-entry hooks, instruction restoration, RIP/rel32 targets, exact space accounting, PIC origin, data caves, overlays and actual execution order.");
    }
}
