using BinaryScalpel.Core;
using BinaryScalpel.Desktop.Services;
using BinaryScalpel.Desktop.ViewModels;
using BinaryScalpel.Models;

internal static class RegressionChecks
{
    public static async Task Run(string sample, string directory)
    {
        directory = Path.GetFullPath(directory);
        Directory.CreateDirectory(directory);
        int checks = 0;
        void Check(bool value, string reason) { if (!value) throw new Exception(reason); checks++; }
        void Reject<T>(Action action, string reason) where T : Exception
        {
            try { action(); } catch (T) { checks++; return; }
            throw new Exception(reason);
        }
        var document = WorkbenchService.Open(sample);
        uint ep = document.Analyzer.GetEntryPointRva();
        Check(WorkbenchService.ParseAddress($"0x{document.Analyzer.ImageBase + ep:X}", "VA", document) == ep, "VA conversion");
        Check(WorkbenchService.ParseAddress($"0x{document.Analyzer.RvaToOffset(ep):X}", "File offset", document) == ep, "Offset conversion");
        Reject<ArgumentException>(() => WorkbenchService.CreatePayload(0, "0", "", ""), "Zero NOP count accepted");
        Reject<ArgumentException>(() => WorkbenchService.CreatePayload(1, "", "9", ""), "Partial byte accepted");
        Reject<ArgumentException>(() => WorkbenchService.CreatePayload(1, "", "GG", ""), "Invalid hex accepted");
        Reject<InvalidOperationException>(() => new ImpactAnalyzer(document.Analyzer).Analyze(ep + 1, 16), "Split instruction accepted");
        Reject<OperationCanceledException>(() => new ImpactAnalyzer(document.Analyzer).Analyze(ep, 16, cancellationToken: new(true)), "Cancellation ignored");

        // The same forward rel8 branch fits at 126, but overflows at 128 after insertion.
        byte[] branch = Enumerable.Repeat((byte)0x90, 256).ToArray();
        branch[0] = 0xEB; branch[1] = 0x7E;
        Array.Fill(branch, (byte)0xCC, 160, 96);
        var engine = new ImpactAnalyzer(new PeAnalyzer(Fixture(branch)));
        Check(engine.Analyze(0x1002, 1).IsFeasible, "rel8 +127 should remain feasible");
        var blocked = engine.Analyze(0x1002, 2);
        Check(!blocked.IsFeasible && blocked.ShortJumpsNeedingExpansion.Count == 1, "rel8 +128 should be blocked");

        // Eight CC bytes inside movabs are an immediate, not absorbable padding.
        byte[] operand = Enumerable.Repeat((byte)0x90, 256).ToArray();
        operand[0] = 0x48; operand[1] = 0xB8; Array.Fill(operand, (byte)0xCC, 2, 8);
        operand[10] = 0xC3; Array.Fill(operand, (byte)0xCC, 11, 245);
        var plan = new ImpactAnalyzer(new PeAnalyzer(Fixture(operand))).Analyze(0x1000, 16);
        Check(plan.PaddingRegions.All(r => r.Rva >= 0x100B), "Immediate operand was consumed as padding");

        byte[] integers = new uint[] { 0x1001, 0x1003, 0x1005, 0x1007 }.SelectMany(BitConverter.GetBytes).ToArray();
        byte[] tableCode = Enumerable.Repeat((byte)0x90, 256).ToArray();
        var unprovenTable = new IcedDisassembler(new PeAnalyzer(Fixture(tableCode, integers)));
        Check(unprovenTable.CollectJumpTableReferences().Count == 0, "Ordinary integers mistaken for an RVA table");
        // mov eax, [rdx + rax*4 + 0x2000]: the same data has explicit code-backed evidence.
        new byte[] { 0x8B, 0x84, 0x82, 0x00, 0x20, 0x00, 0x00 }.CopyTo(tableCode, 0);
        var provenTable = new IcedDisassembler(new PeAnalyzer(Fixture(tableCode, integers)));
        Check(provenTable.CollectJumpTableReferences().Count == 4, "Code-backed data table was missed");

        var zone = new ShiftZone { StartRva = 0x1000, EndRva = 0x1010, ShiftAmount = 4, AbsorbingPaddingRva = 0x1010, AbsorbingPaddingSize = 4 };
        Check(AddressMapping.EndShift(_ => 0, [zone], 0x1010) == 4, "Exclusive function end at padding start");
        Check(AddressMapping.EndShift(_ => 0, [zone], 0x1014) == 0, "Exclusive function end after consumed padding");

        var vm = new WorkbenchViewModel();
        await vm.OpenAsync(sample); await vm.AnalyzeAsync();
        Check(vm.CanExport && vm.HasPreview && vm.Zones.Count > 0, "View model did not publish a verified preview");
        vm.NopCount = "17";
        Check(!vm.CanExport && !vm.HasAnalysis && vm.PreviewInstructions.Count == 0, "Edited configuration retained an old export");
        await vm.AnalyzeAsync();
        await vm.OpenAsync(sample);
        Check(!vm.CanExport && vm.Zones.Count == 0 && vm.PreviewInstructions.Count == 0, "Reopening retained the previous plan");

        // Reusing decoded facts must not retain a previous edit's address/length filters.
        var repeated = WorkbenchService.Open(sample);
        WorkbenchService.Analyze(repeated, ep + 4, new byte[3], "test", new Progress<string>(), CancellationToken.None);
        var cachedEdit = WorkbenchService.Analyze(repeated, ep, new byte[16], "test", new Progress<string>(), CancellationToken.None);
        var freshEdit = WorkbenchService.Analyze(WorkbenchService.Open(sample), ep, new byte[16], "test", new Progress<string>(), CancellationToken.None);
        Check(cachedEdit.Output!.AsSpan().SequenceEqual(freshEdit.Output), "Cached facts changed the output after a different insertion");

        string copy = Path.Combine(directory, "source-copy.exe");
        File.Copy(sample, copy, true);
        var copiedDocument = WorkbenchService.Open(copy);
        var edit = WorkbenchService.Analyze(copiedDocument, ep, new byte[] { 0x90 }, "NOP", new Progress<string>(), CancellationToken.None);
        await File.AppendAllTextAsync(copy, "changed");
        try { await WorkbenchService.ExportAsync(edit, Path.Combine(directory, "should-not-exist.exe")); throw new Exception("Changed source was exported"); }
        catch (InvalidOperationException ex) when (ex.Message.Contains("changed on disk")) { checks++; }
        Console.WriteLine($"PASS {checks} regression checks: address conversion, invalid input, instruction boundaries, cancellation, rel8 limits, operand padding, exclusive ends, preview invalidation and source changes.");
    }

    internal static byte[] Fixture(byte[] code, byte[]? rdata = null)
    {
        byte[] data = new byte[rdata is null ? 0x400 : 0x600];
        using var writer = new BinaryWriter(new MemoryStream(data));
        void W16(int offset, ushort value) { writer.BaseStream.Position = offset; writer.Write(value); }
        void W32(int offset, uint value) { writer.BaseStream.Position = offset; writer.Write(value); }
        W16(0, 0x5A4D); W32(0x3C, 0x80); W32(0x80, 0x4550);
        W16(0x84, 0x8664); W16(0x86, (ushort)(rdata is null ? 1 : 2)); W16(0x94, 240); W16(0x96, 0x22);
        int opt = 0x98;
        W16(opt, 0x20B); W32(opt + 4, 0x200); W32(opt + 16, 0x1000); W32(opt + 20, 0x1000);
        writer.BaseStream.Position = opt + 24; writer.Write(0x140000000UL);
        W32(opt + 32, 0x1000); W32(opt + 36, 0x200); W16(opt + 40, 6);
        W32(opt + 56, rdata is null ? 0x2000u : 0x3000u); W32(opt + 60, 0x200); W16(opt + 68, 3); W32(opt + 108, 16);
        int section = opt + 240;
        writer.BaseStream.Position = section; writer.Write(System.Text.Encoding.ASCII.GetBytes(".text\0\0\0"));
        W32(section + 8, (uint)code.Length); W32(section + 12, 0x1000); W32(section + 16, 0x200); W32(section + 20, 0x200); W32(section + 36, 0x60000020);
        code.CopyTo(data, 0x200);
        if (rdata is not null)
        {
            section += 40;
            writer.BaseStream.Position = section; writer.Write(System.Text.Encoding.ASCII.GetBytes(".rdata\0\0"));
            W32(section + 8, (uint)rdata.Length); W32(section + 12, 0x2000); W32(section + 16, 0x200); W32(section + 20, 0x400); W32(section + 36, 0x40000040);
            rdata.CopyTo(data, 0x400);
        }
        return data;
    }
}
