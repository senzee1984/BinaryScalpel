using BinaryScalpel.Models;
using Iced.Intel;

namespace BinaryScalpel.Core;

public partial class IcedDisassembler
{
    private List<Instruction>? _synchronized;
    private readonly InstructionInfoFactory _infoFactory = new();
    private readonly Dictionary<uint, HashSet<uint>> _instructionStarts = new();
    private List<Reference>? _codeReferences;
    private List<Reference>? _dispReferences;

    internal void ReleaseTransientDecodeState()
    {
        // Retain compact reference facts for re-analysis, not millions of decoded instructions.
        _synchronized = null;
        _instructionStarts.Clear();
    }

    private static bool HasMemoryOperand(Instruction instruction)
    {
        for (int i = 0; i < instruction.OpCount; i++)
            if (instruction.GetOpKind(i) == OpKind.Memory) return true;
        return false;
    }

    private bool IsCodeTarget(uint rva)
    {
        var function = _analyzer.FunctionContaining(rva);
        if (function is null) return false;
        if (rva == function.Value.Start) return true;
        if (!_instructionStarts.TryGetValue(function.Value.Start, out var starts))
        {
            starts = DecodeLinear(function.Value.Start, function.Value.End).Select(i => (uint)i.IP).ToHashSet();
            _instructionStarts.Add(function.Value.Start, starts);
        }
        return starts.Contains(rva);
    }

    private bool TableEntryNearFunction(uint instructionRva, uint tableRva)
    {
        var value = _analyzer.ReadRva32(tableRva);
        var text = _analyzer.GetTextSection();
        if (value is null || text is null || value < text.Rva || value >= (long)text.Rva + text.VirtualSize) return false;
        var function = _analyzer.FunctionContaining(instructionRva) ?? (instructionRva, instructionRva + 1);
        return value >= (long)function.Item1 - 0x10000 && value < (long)function.Item2 + 0x10000;
    }

    private IEnumerable<uint> CodeBackedDataTables()
    {
        var text = _analyzer.GetTextSection();
        if (text is null) yield break;
        var dataSections = _analyzer.Sections.Where(s => s.Name is not (".text" or ".pdata" or ".reloc" or ".rsrc" or ".xdata")).ToArray();
        uint position = text.Rva, end = text.Rva + text.RawSize;
        while (position < end)
        {
            uint lastEnd = position;
            foreach (var instruction in DecodeLinear(position, Math.Min(position + 0x10000, end)))
            {
                lastEnd = (uint)instruction.NextIP;
                if (instruction.IsIPRelativeMemoryOperand || instruction.MemoryIndex == Register.None || instruction.MemoryIndexScale != 4 ||
                    !HasMemoryOperand(instruction)) continue;
                ulong table = instruction.MemoryDisplacement64;
                if (table == 0 || table > int.MaxValue) continue;
                if (dataSections.Any(s => table >= s.Rva && table < (ulong)s.Rva + s.VirtualSize) && TableEntryNearFunction((uint)instruction.IP, (uint)table))
                    yield return (uint)table;
            }
            position = lastEnd > position ? lastEnd : position + 1;
        }
    }

    public IEnumerable<Instruction> DecodeLinear(uint start, uint end)
    {
        var off = _analyzer.RvaToOffset(start);
        if (off is null || end <= start) yield break;
        int count = (int)Math.Min(end - start, _rawData.Length - off.Value);
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(_rawData, (int)off.Value, count));
        decoder.IP = start;
        while (decoder.IP < end)
        {
            var ins = decoder.Decode();
            if (ins.IsInvalid || ins.NextIP > end) yield break;
            yield return ins;
        }
    }

    private List<Instruction> DecodeSynchronized()
    {
        if (_synchronized is not null) return _synchronized;
        var result = new List<Instruction>();
        var text = _analyzer.GetTextSection();
        if (text is null) return result;
        uint start = text.Rva, end = text.Rva + Math.Min(text.VirtualSize, text.RawSize);
        var sync = _analyzer.GetFunctionStartAddresses();
        var (cfg, info) = _analyzer.CollectCfgReferences();
        var data = new Dictionary<uint, uint>();
        foreach (var r in cfg.Where(r => r.RefType == RefType.CfgFunction && r.TargetRva >= start && r.TargetRva < end))
        {
            sync.Add(r.TargetRva);
            if ((info.GuardFlags & 0x00800000) != 0 && r.InstructionSize > 4 && r.TargetRva >= start + 8)
            {
                var off = _analyzer.RvaToOffset(r.LocationRva + 4);
                if (off is { } o && (_rawData[o] & 8) != 0) data[r.TargetRva - 8] = r.TargetRva;
            }
        }
        var stops = sync.Concat(data.Keys).Where(x => start < x && x < end).Append(end).Distinct().Order().ToArray();
        uint pos = start;
        int stopIndex = 0;
        while (pos < end)
        {
            if (data.TryGetValue(pos, out uint dataEnd)) { pos = dataEnd; continue; }
            while (stopIndex < stops.Length && stops[stopIndex] <= pos) stopIndex++;
            uint stop = stopIndex < stops.Length ? stops[stopIndex] : end;
            bool progressed = false;
            uint last = pos;
            foreach (var ins in DecodeLinear(pos, stop)) { result.Add(ins); progressed = true; last = (uint)ins.NextIP; }
            if (progressed && last > stop - Math.Min(16u, stop)) { pos = stop; continue; }
            pos = progressed ? last : pos + 1;
            while (pos < stop && _analyzer.RvaToOffset(pos) is { } o && _rawData[o] is 0 or 0xCC) pos++;
            if (pos < stop && !progressed)
            {
                uint probe = pos;
                for (; probe < Math.Min(pos + 256, stop); probe++)
                {
                    var off = _analyzer.RvaToOffset(probe); if (off is null) break;
                    byte b = _rawData[off.Value];
                    if (b is 0x48 or 0x4C or 0x55 or 0x56 or 0x57 or 0x53 or 0x41 or 0x40 || b is >= 0x50 and <= 0x5F) break;
                    if (b is not (0 or 0xCC or 0x90)) { probe = Math.Min((pos + 15) / 16 * 16, stop); break; }
                }
                pos = Math.Min(probe, stop);
            }
        }
        return _synchronized = result;
    }

    private bool Writes(Instruction ins, Register reg) => _infoFactory.GetInfo(ins).GetUsedRegisters()
        .Any(r => r.Register.GetFullRegister() == reg.GetFullRegister() && r.Access is OpAccess.Write or OpAccess.CondWrite or OpAccess.ReadWrite or OpAccess.ReadCondWrite);

    private bool IsTextTableOperand(Instruction ins, bool imageBaseKnown)
    {
        if (imageBaseKnown) return true;
        if (ins.MemoryBase == Register.None || ins.MemoryIndex == Register.None || ins.MemoryIndexScale is not (1 or 4) ||
            ins.MemoryBase.GetFullRegister() is Register.RSP or Register.RBP) return false;
        if (_infoFactory.GetInfo(ins).GetUsedMemory().Any(x => x.Access is OpAccess.Write or OpAccess.ReadWrite or OpAccess.CondWrite or OpAccess.ReadCondWrite)) return false;
        var fn = _analyzer.FunctionContaining((uint)ins.IP) ?? ((uint)Math.Max(0, (long)ins.IP - 0x1000), (uint)ins.IP + 0x1000);
        uint table = (uint)ins.MemoryDisplacement64;
        if ((long)table < (long)fn.Item1 - 0x100 || table >= (long)fn.Item2 + 0x1000) return false;
        if (ins.MemoryIndexScale != 4) return true;
        return TableEntryNearFunction((uint)ins.IP, table);
    }

    private ConstantOffsets Constants(Instruction instruction)
    {
        var offset = _analyzer.RvaToOffset((uint)instruction.IP)!.Value;
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(_rawData, (int)offset, instruction.Length));
        decoder.IP = instruction.IP;
        var decoded = decoder.Decode();
        return decoder.GetConstantOffsets(decoded);
    }

    private List<Reference> CurrentCodeReferences(uint? scanStart, uint? scanEnd, uint? filter)
    {
        if (_codeReferences is not null)
            return _codeReferences.Where(r => (!scanStart.HasValue || r.LocationRva >= scanStart) &&
                (!scanEnd.HasValue || r.LocationRva < scanEnd) && (!filter.HasValue || r.LocationRva >= filter || r.TargetRva >= filter)).ToList();
        var refs = new List<Reference>();
        foreach (var ins in DecodeSynchronized())
        {
            bool branch = ins.Op0Kind == OpKind.NearBranch64 && (ins.FlowControl is FlowControl.Call or FlowControl.UnconditionalBranch or FlowControl.ConditionalBranch);
            if (!branch && !ins.IsIPRelativeMemoryOperand) continue;
            var c = Constants(ins);
            if (branch)
            {
                var type = ins.FlowControl == FlowControl.Call ? RefType.RelCall : ins.FlowControl == FlowControl.UnconditionalBranch
                    ? c.ImmediateSize == 1 ? RefType.RelShortJmp : RefType.RelJmp
                    : c.ImmediateSize == 1 ? RefType.RelShortJcc : RefType.RelJcc;
                if (ins.NearBranch64 <= uint.MaxValue && c.ImmediateSize is 1 or 4)
                    refs.Add(new(type, (uint)ins.IP, (uint)ins.NearBranch64, ins.Length, c.ImmediateOffset, c.ImmediateSize));
            }
            if (ins.IsIPRelativeMemoryOperand && ins.IPRelativeMemoryAddress <= uint.MaxValue && c.DisplacementSize == 4)
                refs.Add(new(RefType.RipRelative, (uint)ins.IP, (uint)ins.IPRelativeMemoryAddress, ins.Length, c.DisplacementOffset, 4));
        }
        _codeReferences = refs;
        return CurrentCodeReferences(scanStart, scanEnd, filter);
    }

    private List<Reference> CurrentDisp32References()
    {
        if (_dispReferences is not null) return new(_dispReferences);
        var refs = new List<Reference>();
        var text = _analyzer.GetTextSection(); if (text is null) return refs;
        var bases = new HashSet<Register>();
        var starts = _analyzer.GetFunctionStartAddresses();
        foreach (var ins in DecodeSynchronized())
        {
            if (starts.Contains((uint)ins.IP)) bases.Clear();
            if (!ins.IsIPRelativeMemoryOperand && HasMemoryOperand(ins))
            {
                uint disp = (uint)ins.MemoryDisplacement64;
                if (text.Rva <= disp && disp < (long)text.Rva + text.VirtualSize && IsTextTableOperand(ins, bases.Contains(ins.MemoryBase.GetFullRegister())))
                {
                    var c = Constants(ins);
                    if (c.DisplacementSize == 4) refs.Add(new(RefType.Disp32TextPtr, (uint)ins.IP, disp, ins.Length, c.DisplacementOffset, 4));
                }
            }
            if (ins.Mnemonic == Mnemonic.Lea && ins.IsIPRelativeMemoryOperand && ins.IPRelativeMemoryAddress == 0)
                bases.Add(ins.Op0Register.GetFullRegister());
            else foreach (var reg in bases.ToArray()) if (Writes(ins, reg)) bases.Remove(reg);
        }
        _dispReferences = refs;
        return new(refs);
    }

    private HashSet<uint> CurrentInlineTables(uint textStart, uint textEnd)
    {
        var tables = new HashSet<uint>();
        foreach (var (b, e) in _analyzer.GetFunctionRanges())
        {
            if (b < textStart || e > textEnd) continue;
            var todo = new Queue<uint>(); todo.Enqueue(b);
            var seen = new HashSet<uint>();
            while (todo.Count > 0)
            {
                uint pos = todo.Dequeue();
                foreach (var ins in DecodeLinear(pos, e))
                {
                    if (!seen.Add((uint)ins.IP)) break;
                    if (ins.FlowControl is FlowControl.ConditionalBranch or FlowControl.UnconditionalBranch &&
                        ins.Op0Kind == OpKind.NearBranch64 && ins.NearBranch64 >= b && ins.NearBranch64 < e)
                        todo.Enqueue((uint)ins.NearBranch64);
                    if (ins.Mnemonic is Mnemonic.Mov or Mnemonic.Movsxd && !ins.IsIPRelativeMemoryOperand &&
                        HasMemoryOperand(ins) && ins.MemoryIndex != Register.None && ins.MemoryIndexScale == 4 &&
                        ins.MemoryDisplacement64 >= textStart && ins.MemoryDisplacement64 < textEnd && IsTextTableOperand(ins, false))
                    {
                        uint table = (uint)ins.MemoryDisplacement64;
                        tables.Add(table);
                    }
                    if (ins.FlowControl is FlowControl.Return or FlowControl.UnconditionalBranch or FlowControl.IndirectBranch) break;
                }
            }
        }
        return tables;
    }

    public (List<Reference> Refs, List<(uint Rva, string Reason)> Unresolved) CollectRelativeJumpTableReferences()
    {
        var refs = new List<Reference>(); var unresolved = new List<(uint, string)>(); var seen = new HashSet<uint>();
        var text = _analyzer.GetTextSection(); if (text is null) return (refs, unresolved);
        foreach (var (b, e) in _analyzer.GetFunctionRanges())
        {
            if (b < text.Rva || e > (long)text.Rva + text.VirtualSize) continue;
            var instructions = DecodeLinear(b, Math.Min(e, b + 0x40040)).ToList();
            for (int k = 0; k + 2 < instructions.Count; k++)
            {
                var ld = instructions[k]; var add = instructions[k + 1]; var jmp = instructions[k + 2];
                if (ld.Mnemonic != Mnemonic.Movsxd || ld.Op1Kind != OpKind.Memory || ld.MemoryBase == Register.None || ld.MemoryIndex == Register.None ||
                    ld.MemoryIndexScale != 4 || ld.MemoryDisplacement64 != 0) continue;
                var rt = ld.MemoryBase.GetFullRegister(); var ri = ld.MemoryIndex.GetFullRegister(); var rx = ld.Op0Register.GetFullRegister();
                if (add.Mnemonic != Mnemonic.Add || add.Op0Kind != OpKind.Register || add.Op1Kind != OpKind.Register ||
                    add.Op0Register.GetFullRegister() != rx || add.Op1Register.GetFullRegister() != rt ||
                    jmp.Mnemonic != Mnemonic.Jmp || jmp.Op0Kind != OpKind.Register || jmp.Op0Register.GetFullRegister() != rx) continue;
                uint? table = null;
                for (int j = k - 1; j >= Math.Max(0, k - 12); j--)
                {
                    var ins = instructions[j];
                    if (ins.Mnemonic == Mnemonic.Lea && ins.IsIPRelativeMemoryOperand && ins.Op0Register.GetFullRegister() == rt)
                    { table = (uint)ins.IPRelativeMemoryAddress; break; }
                    if (Writes(ins, rt)) break;
                }
                if (table is null or 0 || !seen.Add(table.Value)) continue;
                int? count = RelativeBound(instructions, k, ri);
                string? error = count is null or <= 0 or > 0x10000 ? "Table length is not proven by a compare/branch or mask." :
                    table >= text.Rva && table < (long)text.Rva + text.VirtualSize ? "Relative table is stored inside .text." : null;
                var entries = new List<Reference>();
                if (error is null)
                    for (int n = 0; n < count; n++)
                    {
                        uint loc = table!.Value + (uint)(n * 4); var value = _analyzer.ReadRva32(loc);
                        long target = (long)table.Value + unchecked((int)(value ?? 0));
                        if (value is null || target < b || target >= e) { error = "A relative table entry does not point into its owning function."; break; }
                        entries.Add(new(RefType.RelTableEntry, loc, (uint)target, 4, 0, 4, table.Value));
                    }
                if (error is null) refs.AddRange(entries); else unresolved.Add(((uint)ld.IP, error));
            }
        }
        return (refs, unresolved);
    }

    private int? RelativeBound(List<Instruction> instructions, int k, Register index)
    {
        Mnemonic? branch = null;
        for (int j = k - 1; j >= Math.Max(0, k - 24); j--)
        {
            var ins = instructions[j];
            if (branch is null && ins.Mnemonic is Mnemonic.Ja or Mnemonic.Jae) { branch = ins.Mnemonic; continue; }
            bool immediate = ins.Op1Kind is OpKind.Immediate8 or OpKind.Immediate32 or OpKind.Immediate8to32 or OpKind.Immediate8to64 or OpKind.Immediate32to64;
            if (branch is not null && ins.Mnemonic == Mnemonic.Cmp)
                return ins.Op0Kind == OpKind.Register && ins.Op0Register.GetFullRegister() == index && immediate
                    ? unchecked((int)ins.GetImmediate(1)) + (branch == Mnemonic.Ja ? 1 : 0) : null;
            if (!Writes(ins, index))
            { if (branch is not null && ins.Mnemonic is not (Mnemonic.Mov or Mnemonic.Movzx or Mnemonic.Movsxd or Mnemonic.Lea)) return null; continue; }
            if (branch is null && ins.Mnemonic == Mnemonic.And && immediate && ins.Op0Register.GetFullRegister() == index)
                return unchecked((int)ins.GetImmediate(1)) + 1;
            if (ins.Mnemonic is Mnemonic.Mov or Mnemonic.Movzx && ins.Op0Kind == OpKind.Register && ins.Op1Kind == OpKind.Register)
                index = ins.Op1Register.GetFullRegister();
            else return null;
        }
        return null;
    }
}
