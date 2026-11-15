using System.Buffers.Binary;
using BinaryScalpel.Core;
using Iced.Intel;
using Decoder = Iced.Intel.Decoder;

namespace BinaryScalpel.Desktop.Services;

public sealed record HookSite(uint Rva, uint Offset, byte[] OriginalBytes)
{
    public int OverwriteSize => OriginalBytes.Length;
    public uint ReturnRva => checked(Rva + (uint)OverwriteSize);
}

public sealed record TrampolineInfo(HookSite Hook, uint Rva, byte[] RestoredBytes, int PayloadSize)
{
    public uint PayloadRva => checked(Rva + (uint)RestoredBytes.Length);
    public int RequiredSpace => checked(RestoredBytes.Length + PayloadSize + 5);
    public int TotalFootprint => checked(Hook.OverwriteSize + RequiredSpace);
}

/// <summary>The traditional inline trampoline used by Python Methods 1/2.</summary>
public static class TrampolineService
{
    public static HookSite ReadHook(BinaryDocument document, uint rva, CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        if (!WorkbenchService.SupportsInsertion(document)) throw new NotSupportedException("Editing requires a native AMD64 image.");
        var pe = document.Analyzer;
        var section = pe.GetSectionForRva(rva);
        uint? offset = pe.RvaToOffset(rva);
        if (section?.IsExecutable != true || offset is null || offset >= pe.RawData.Length)
            throw new InvalidOperationException("Choose a file-backed instruction in an executable section.");
        ulong end = Math.Min((ulong)section.Rva + Math.Min(section.VirtualSize, section.RawSize), uint.MaxValue);
        int available = checked((int)Math.Min(Math.Min(end - rva, 19UL), (ulong)pe.RawData.Length - offset.Value));
        if (available < 5) throw new InvalidOperationException("Not enough mapped bytes for a 5-byte JMP at the hook point.");

        // Check against a known function/entry anchor when available. Raw disassembly alone
        // cannot prove that an arbitrary byte in an unrecognized code region is a boundary.
        var function = pe.FunctionContaining(rva);
        uint anchor = function?.Start ?? (pe.GetEntryPointRva() >= section.Rva && pe.GetEntryPointRva() <= rva
            ? pe.GetEntryPointRva() : section.Rva);
        if (rva - anchor <= 0x100000)
        {
            foreach (var ins in new IcedDisassembler(pe).DecodeLinear(anchor, checked(rva + (uint)available)))
            {
                token.ThrowIfCancellationRequested();
                if (ins.IP == rva) break;
                if (ins.IP < rva && ins.NextIP > rva)
                    throw new InvalidOperationException($"RVA 0x{rva:X} splits an instruction. Choose 0x{ins.IP:X} or 0x{ins.NextIP:X}.");
            }
        }
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(pe.RawData, (int)offset.Value, available));
        decoder.IP = rva;
        while (decoder.IP - rva < 5)
        {
            var ins = decoder.Decode();
            if (ins.IsInvalid) throw new InvalidOperationException($"Could not decode complete instructions at hook RVA 0x{rva:X}.");
        }
        int length = checked((int)(decoder.IP - rva));
        var hook = new HookSite(rva, offset.Value, pe.RawData.AsSpan((int)offset.Value, length).ToArray());
        if (pe.CollectRelocationReferences().Any(r => r.LocationRva < hook.ReturnRva && (ulong)r.LocationRva + (uint)r.RefSize > rva))
            throw new InvalidOperationException("The overwritten instructions contain base-relocation storage. Moving those relocation entries is not supported; choose another hook point.");
        // Validate unsupported relative forms before choosing a destination.
        Relocate(hook, rva);
        return hook;
    }

    public static byte[] Relocate(HookSite hook, uint destination)
    {
        byte[] result = (byte[])hook.OriginalBytes.Clone();
        var decoder = Decoder.Create(64, new ByteArrayCodeReader(hook.OriginalBytes));
        decoder.IP = hook.Rva;
        while (decoder.IP < hook.ReturnRva)
        {
            var ins = decoder.Decode();
            if (ins.IsInvalid) throw new InvalidOperationException("Could not decode the overwritten instructions.");
            var offsets = decoder.GetConstantOffsets(in ins);
            int start = checked((int)(ins.IP - hook.Rva));
            long newNext = (long)destination + start + ins.Length;
            bool relativeBranch = Enumerable.Range(0, ins.OpCount).Any(i => ins.GetOpKind(i) is OpKind.NearBranch16 or OpKind.NearBranch32 or OpKind.NearBranch64);
            if (relativeBranch)
            {
                if (offsets.ImmediateSize != 4)
                    throw new InvalidOperationException($"Cannot relocate short branch at 0x{ins.IP:X}; choose another hook point (same restriction as the Python prototype).");
                if (ins.NearBranchTarget >= hook.Rva && ins.NearBranchTarget < hook.ReturnRva)
                    throw new InvalidOperationException("A restored branch targets the overwritten hook region. Choose another hook point.");
                WriteRelative(result.AsSpan(start + offsets.ImmediateOffset, 4), (long)ins.NearBranchTarget - newNext);
            }
            if (ins.IsIPRelativeMemoryOperand)
            {
                if (ins.MemoryBase != Register.RIP || offsets.DisplacementSize != 4)
                    throw new InvalidOperationException("Only RIP-relative disp32 operands can be relocated here.");
                if (ins.IPRelativeMemoryAddress >= hook.Rva && ins.IPRelativeMemoryAddress < hook.ReturnRva)
                    throw new InvalidOperationException("A restored RIP-relative operand refers to the overwritten hook region.");
                WriteRelative(result.AsSpan(start + offsets.DisplacementOffset, 4), (long)ins.IPRelativeMemoryAddress - newNext);
            }
        }
        return result;
    }

    public static byte[] Jump(uint from, uint to)
    {
        byte[] jump = [0xE9, 0, 0, 0, 0];
        WriteRelative(jump.AsSpan(1), (long)to - ((long)from + 5));
        return jump;
    }

    private static void WriteRelative(Span<byte> target, long displacement)
    {
        if (displacement is < int.MinValue or > int.MaxValue)
            throw new InvalidOperationException("Trampoline or relocated operand exceeds the signed rel32 range. Choose a closer cave or another hook point.");
        BinaryPrimitives.WriteInt32LittleEndian(target, (int)displacement);
    }
}
