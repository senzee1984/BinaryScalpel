using BinaryScalpel.Core;

namespace BinaryScalpel.Desktop.Services;

public static class BuildIdentity
{
    public static string Version { get; } = typeof(WorkbenchService).Assembly.GetName().Version?.ToString(3) ?? "unknown";
    public static string EngineId { get; } = typeof(PeAnalyzer).Assembly.ManifestModule.ModuleVersionId.ToString("N");
    public static string Details => $"BinaryScalpel Desktop {Version}\nEngine: {EngineId}\n{typeof(PeAnalyzer).Assembly.Location}";
}
