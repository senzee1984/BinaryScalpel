using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using BinaryScalpel.Desktop.Services;

internal static class Benchmark
{
    public static async Task Run(string source, string bin, string destination)
    {
        Directory.CreateDirectory(destination);
        var watch = Stopwatch.StartNew();
        var document = WorkbenchService.Open(source);
        double open = watch.Elapsed.TotalMilliseconds;
        byte[] payload = File.ReadAllBytes(bin);
        var runs = new List<object>();
        for (int i = 0; i < 2; i++)
        {
            watch.Restart();
            var progress = new Timings(watch);
            var edit = WorkbenchService.Analyze(document, document.Analyzer.GetEntryPointRva(), payload, "BIN", progress, CancellationToken.None);
            double analysis = watch.Elapsed.TotalMilliseconds;
            progress.Report("Analysis returned");
            watch.Restart();
            await WorkbenchService.ExportAsync(edit, Path.Combine(destination, $"run-{i + 1}.exe"));
            double export = watch.Elapsed.TotalMilliseconds;
            string hash = Convert.ToHexString(SHA256.HashData(edit.Output!));
            runs.Add(new { run = i + 1, analysis_ms = analysis, export_ms = export, sha256 = hash, phases = progress.Phases });
            Console.WriteLine($"Run {i + 1}: analysis {analysis:F1} ms, export {export:F1} ms, SHA256 {hash}");
            foreach (var phase in progress.Phases) Console.WriteLine($"  {phase.ElapsedMs:F1} ms: {phase.Stage}");
        }
        await File.WriteAllTextAsync(Path.Combine(destination, "timings.json"), JsonSerializer.Serialize(new {
            source = document.Path, source_sha256 = document.Sha256, open_ms = open, runs
        }, new JsonSerializerOptions { WriteIndented = true }));
    }

    private sealed class Timings(Stopwatch watch) : IProgress<string>
    {
        public List<Phase> Phases { get; } = [];
        public void Report(string message) => Phases.Add(new(watch.Elapsed.TotalMilliseconds, message));
    }
    private sealed record Phase(double ElapsedMs, string Stage);
}
