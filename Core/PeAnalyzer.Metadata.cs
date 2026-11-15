using AsmResolver.PE.File.Headers;
using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

public partial class PeAnalyzer
{
    private List<(uint StartRva, uint EndRva)>? _functionRangeCache;
    public (uint Start, uint End)? FunctionContaining(uint rva)
    {
        var ranges = _functionRangeCache ??= GetFunctionRanges().OrderBy(x => x.StartRva).ToList();
        int lo = 0, hi = ranges.Count - 1;
        while (lo <= hi)
        {
            int mid = (lo + hi) / 2;
            if (ranges[mid].StartRva <= rva) lo = mid + 1; else hi = mid - 1;
        }
        return hi >= 0 && rva < ranges[hi].EndRva ? ranges[hi] : null;
    }

    public uint? ReadRva32(uint rva)
    {
        var off = RvaToOffset(rva);
        return off is { } o && (long)o + 4 <= _rawData.Length ? ReadUInt32(o) : null;
    }

    public List<Reference> CollectUnwindExtraReferences()
    {
        var refs = new List<Reference>();
        foreach (var (field, begin, end, flags, _, _) in EnumerateUnwind())
        {
            if ((flags & 3) != 0) refs.AddRange(ParseScopeTable(field + 4, begin, end));
            else if ((flags & 4) != 0 && ReadRva32(field) is { } cb && ReadRva32(field + 4) is { } ce)
            {
                refs.Add(new(RefType.ChainBegin, field, cb, 4, 0, 4));
                refs.Add(new(RefType.ChainEnd, field + 4, ce, 4, 0, 4));
            }
        }
        return refs;
    }

    private IEnumerable<(uint Field, uint Begin, uint End, int Flags, uint Unwind, uint Size)> EnumerateUnwind()
    {
        var dir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        var seen = new HashSet<uint>();
        for (uint i = 0; i + 12 <= dir.Size; i += 12)
        {
            var b = ReadRva32(dir.VirtualAddress + i);
            var e = ReadRva32(dir.VirtualAddress + i + 4);
            var u = ReadRva32(dir.VirtualAddress + i + 8);
            if (b is null || e is null || u is null) break;
            if (!seen.Add(u.Value)) continue;
            var off = RvaToOffset(u.Value);
            if (off is null || (long)off.Value + 4 > _rawData.Length) continue;
            int flags = _rawData[off.Value] >> 3;
            uint size = 4 + (uint)((_rawData[off.Value + 2] * 2 + 3) & ~3);
            yield return (u.Value + size, b.Value, e.Value, flags, u.Value, size);
        }
    }

    private List<Reference> ParseScopeTable(uint table, uint fnBegin, uint fnEnd)
    {
        var refs = new List<Reference>();
        var count = ReadRva32(table);
        var text = GetTextSection();
        if (count is null or < 1 or > 64 || text is null) return refs;
        for (uint i = 0; i < count; i++)
        {
            uint r = table + 4 + i * 16;
            var b = ReadRva32(r); var e = ReadRva32(r + 4);
            var h = ReadRva32(r + 8); var t = ReadRva32(r + 12);
            if (b is null || e is null || h is null || t is null ||
                !(fnBegin <= b && b < e && e <= fnEnd) ||
                !(h <= 1 || (text.Rva <= h && h < text.Rva + text.VirtualSize)) ||
                !(t == 0 || (fnBegin <= t && t < fnEnd))) return [];
            refs.Add(new(RefType.ScopeBegin, r, b.Value, 4, 0, 4));
            refs.Add(new(RefType.ScopeEnd, r + 4, e.Value, 4, 0, 4));
            if (h > 1) refs.Add(new(RefType.ScopeHandler, r + 8, h.Value, 4, 0, 4));
            if (t > 0) refs.Add(new(RefType.ScopeTarget, r + 12, t.Value, 4, 0, 4));
        }
        return refs;
    }

    public List<(uint StartRva, uint EndRva)> GetFullUnwindRegions()
    {
        var regions = new List<(uint, uint)>();
        foreach (var (field, begin, end, flags, rva, size) in EnumerateUnwind())
        {
            uint n = size;
            if ((flags & 3) != 0)
                n += ParseScopeTable(field + 4, begin, end).Count > 0 ? 8 + ReadRva32(field + 4)!.Value * 16 : 8;
            else if ((flags & 4) != 0) n += 12;
            regions.Add((rva, rva + n));
        }
        return regions;
    }

    public List<Reference> CollectVolatileMetadataReferences()
    {
        var refs = new List<Reference>();
        var dir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.LoadConfigDirectory);
        var lc = RvaToOffset(dir.VirtualAddress);
        var text = GetTextSection();
        // IMAGE_LOAD_CONFIG_DIRECTORY64.VolatileMetadataPointer is at 0x100.
        if (dir.VirtualAddress == 0 || lc is null || text is null || lc + 0x108 > _rawData.Length || ReadUInt32(lc.Value) < 0x108) return refs;
        ulong va = ReadUInt64(lc.Value + 0x100);
        if (va <= ImageBase || va - ImageBase > uint.MaxValue) return refs;
        uint header = (uint)(va - ImageBase);
        if (ReadRva32(header) is not >= 24) return refs;
        uint ar = ReadRva32(header + 8) ?? 0, an = ReadRva32(header + 12) ?? 0;
        uint rr = ReadRva32(header + 16) ?? 0, rn = ReadRva32(header + 20) ?? 0;
        if (ar != 0 && an % 4 == 0 && an <= 0x1000000)
            for (uint k = 0; k < an; k += 4)
            {
                var v = ReadRva32(ar + k); if (v is null) break;
                if (text.Rva <= v && v < text.Rva + text.VirtualSize) refs.Add(new(RefType.VolatileAccess, ar + k, v.Value, 4, 0, 4));
            }
        if (rr != 0 && rn % 8 == 0 && rn <= 0x1000000)
            for (uint k = 0; k < rn; k += 8)
            {
                var b = ReadRva32(rr + k); var n = ReadRva32(rr + k + 4); if (b is null || n is null) break;
                if (text.Rva <= b && b < text.Rva + text.VirtualSize && (ulong)b + n <= (ulong)text.Rva + text.VirtualSize)
                {
                    refs.Add(new(RefType.VolatileRangeBegin, rr + k, b.Value, 8, 0, 4));
                    refs.Add(new(RefType.VolatileRangeSize, rr + k + 4, b.Value + n.Value, 8, 0, 4, b.Value));
                }
            }
        return refs;
    }
}
