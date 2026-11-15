using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

public static class AddressMapping
{
    public static bool IsExclusiveEnd(RefType type) => type is RefType.PdataEnd or RefType.ChainEnd
        or RefType.ScopeEnd or RefType.VolatileRangeSize;

    public static int EndShift(Func<uint, int> shift, IReadOnlyList<ShiftZone> zones, uint end)
    {
        if (end == 0) return shift(end);
        uint last = end - 1;
        foreach (var zone in zones)
        {
            if (zone.StartRva <= last && last < zone.EndRva) return zone.ShiftAmount;
            if (zone.AbsorbingPaddingRva <= last && last < (long)zone.AbsorbingPaddingRva + zone.AbsorbingPaddingSize)
                return checked((int)((long)zone.AbsorbingPaddingRva + zone.ShiftAmount - end));
        }
        return shift(end);
    }
}
