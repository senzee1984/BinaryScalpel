using System.Security.Cryptography;
using System.Text.Json;
using BinaryScalpel.Desktop.Services;

try
{
if (args.Length == 1 && args[0] == "--self-test")
{
    string directory = Path.GetFullPath("artifacts/regression/self-contained");
    Directory.CreateDirectory(directory);
    string fixture = Path.Combine(directory, "source.exe");
    File.WriteAllBytes(fixture, QolChecks.RuntimeFixture());
    await RegressionChecks.Run(fixture, Path.Combine(directory, "core"));
    await QolChecks.Run(fixture, Path.Combine(directory, "qol"));
    await TrampolineChecks.Run(Path.Combine(directory, "trampoline"));
    return;
}
if (args.Length is 8 or 9 && args[0] == "--placement")
{
    var doc = WorkbenchService.Open(args[1]);
    var method = args[2] == "1" ? InsertionMethod.NewSection : InsertionMethod.CodeCave;
    uint hook = WorkbenchService.ParseAddress(args[3], "RVA", doc);
    int payloadKind = args[4] switch { "nop" => 0, "hex" => 1, "bin" => 2, _ => throw new ArgumentException("Payload kind") };
    byte[] bytes = WorkbenchService.CreatePayload(payloadKind, args[5], args[5], args[5]);
    uint? cave = args.Length == 9 ? WorkbenchService.ParseAddress(args[8], "RVA", doc) : null;
    var plan = PlacementService.Prepare(doc, method, bytes, args[4], new SilentProgress(), default, args[7], cave, hook);
    await WorkbenchService.ExportAsync(plan, args[6] + ".exe");
    await File.WriteAllTextAsync(args[6] + ".txt", plan.Report);
    await File.WriteAllTextAsync(args[6] + ".json", JsonSerializer.Serialize(new {
        hook, overwritten = plan.Trampoline!.Hook.OverwriteSize, trampoline = plan.Placement!.Rva,
        offset = plan.Placement.Offset, capacity = plan.Placement.Capacity, section = plan.Placement.Section,
        payload = plan.Trampoline.PayloadRva, continuation = plan.Trampoline.Hook.ReturnRva,
        required = plan.Trampoline.RequiredSpace, footprint = plan.Trampoline.TotalFootprint
    }));
    return;
}
// A dependency-free regression driver. Python parity checks exercise the same service as the UI.
if (args.Length == 3 && args[0] == "--qol-test")
{
    await QolChecks.Run(args[1], args[2]);
    return;
}
if (args.Length == 4 && args[0] == "--benchmark")
{
    await Benchmark.Run(args[1], args[2], args[3]);
    return;
}
if (args.Length == 3 && args[0] == "--self-test")
{
    await RegressionChecks.Run(args[1], args[2]);
    return;
}
if (args.Length != 5)
    throw new ArgumentException("Usage: regression <input> <rva> <nop|hex|bin> <payload> <output-prefix>");
var document = WorkbenchService.Open(args[0]);
uint rva = WorkbenchService.ParseAddress(args[1], "RVA", document);
int kind = args[2] switch { "nop" => 0, "hex" => 1, "bin" => 2, _ => throw new ArgumentException("Unknown payload kind") };
byte[] payload = WorkbenchService.CreatePayload(kind, args[3], args[3], args[3]);
var edit = WorkbenchService.Analyze(document, rva, payload, args[2], new SilentProgress(), CancellationToken.None);
if (edit.Output is not null)
{
    await WorkbenchService.ExportAsync(edit, args[4] + ".exe");
    // Independently inspect the PE entry field and the payload; Verify() also checks every repair.
    var reloaded = WorkbenchService.Open(args[4] + ".exe");
    if (rva == document.Analyzer.GetEntryPointRva() && reloaded.Analyzer.GetEntryPointRva() != rva)
        throw new Exception("Insertion at EP must execute the new bytes.");
    try { await WorkbenchService.ExportAsync(edit, document.Path); throw new Exception("Source overwrite was allowed."); }
    catch (InvalidOperationException ex) when (ex.Message.Contains("original binary")) { }
}
if (Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(document.Path))) != document.Sha256)
    throw new Exception("The source changed.");
await File.WriteAllTextAsync(args[4] + ".json", JsonSerializer.Serialize(new {
    feasible = edit.Analysis.IsFeasible,
    padding = edit.Analysis.AvailablePadding,
    zones = edit.Analysis.ShiftZones.Select(z => new[] { (long)z.StartRva, z.EndRva, z.ShiftAmount, z.AbsorbingPaddingRva, z.AbsorbingPaddingSize }),
    reasons = edit.Analysis.BlockingReasons,
    references = WorkbenchService.AllReferences(edit.Analysis).Select(r => new { type = r.RefType.ToString(), location = r.LocationRva, target = r.TargetRva, size = r.RefSize, offset = r.RefOffset }),
    sha256 = edit.Output is null ? null : Convert.ToHexString(SHA256.HashData(edit.Output))
}, new JsonSerializerOptions { WriteIndented = true }));
await File.WriteAllTextAsync(args[4] + ".txt", edit.Report);
Console.WriteLine($"{document.Name}: {payload.Length} bytes at {rva:X}: feasible={edit.Analysis.IsFeasible}, zones={edit.Zones.Count}, references={edit.References.Count}");
}
catch (Exception ex)
{
    Console.Error.WriteLine(ex);
    Environment.ExitCode = 1;
}
sealed class SilentProgress : IProgress<string> { public void Report(string value) { } }
