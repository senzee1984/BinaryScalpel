namespace BinaryScalpel.Core;

/// <summary>Membership in a union of half-open RVA intervals, without scanning every unwind record per DWORD.</summary>
internal sealed class RvaRangeIndex
{
    private readonly List<(uint Start, uint End)> _ranges = [];

    public RvaRangeIndex(IEnumerable<(uint StartRva, uint EndRva)> ranges)
    {
        foreach (var (start, end) in ranges.Where(r => r.EndRva > r.StartRva).OrderBy(r => r.StartRva))
        {
            if (_ranges.Count > 0 && start <= _ranges[^1].End)
                _ranges[^1] = (_ranges[^1].Start, Math.Max(_ranges[^1].End, end));
            else _ranges.Add((start, end));
        }
    }

    public bool Contains(uint rva)
    {
        int lo = 0, hi = _ranges.Count - 1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (rva < _ranges[mid].Start) hi = mid - 1;
            else if (rva >= _ranges[mid].End) lo = mid + 1;
            else return true;
        }
        return false;
    }
}
