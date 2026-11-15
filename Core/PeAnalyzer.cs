using System.Runtime.InteropServices;
using AsmResolver;
using AsmResolver.PE;
using AsmResolver.PE.File;
using AsmResolver.PE.File.Headers;
using AsmResolver.PE.Relocations;
using AsmResolver.PE.Exports;
using AsmResolver.PE.Tls;
using BinaryScalpel.Models;

namespace BinaryScalpel.Core;

/// <summary>
/// Analyzes PE files for structure and reference collection.
/// Uses AsmResolver for PE parsing.
/// </summary>
public partial class PeAnalyzer
{
    private readonly PEFile _peFile;
    private readonly IPEImage _peImage;
    private readonly byte[] _rawData;
    private readonly Dictionary<string, SectionInfo> _sections = new();

    public ulong ImageBase { get; }
    public bool Is64Bit { get; }

    public PeAnalyzer(string filePath) : this(File.ReadAllBytes(filePath)) { }

    public PeAnalyzer(byte[] bytes)
    {
        _rawData = (byte[])bytes.Clone();
        _peFile = PEFile.FromBytes(_rawData);
        _peImage = PEImage.FromFile(_peFile);

        ImageBase = _peImage.ImageBase;
        Is64Bit = _peFile.OptionalHeader.Magic == OptionalHeaderMagic.PE32Plus;

        // Cache section info
        foreach (var section in _peFile.Sections)
        {
            string name = section.Name ?? "";
            _sections[name] = new SectionInfo
            {
                Name = name,
                Rva = section.Rva,
                VirtualSize = section.GetVirtualSize(),
                RawSize = section.GetPhysicalSize(),
                RawOffset = (uint)section.Offset,
                Characteristics = (uint)section.Characteristics
            };
        }
    }

    public byte[] RawData => _rawData;
    public IReadOnlyCollection<SectionInfo> Sections => _sections.Values;
    public PEFile PeFile => _peFile;
    public IPEImage PeImage => _peImage;

    /// <summary>
    /// Check if the PE is a GUI application (Windows subsystem) vs Console.
    /// </summary>
    public bool IsGuiApplication()
    {
        // PE Subsystem values:
        // 2 = IMAGE_SUBSYSTEM_WINDOWS_GUI
        // 3 = IMAGE_SUBSYSTEM_WINDOWS_CUI (Console)
        var subsystem = _peFile.OptionalHeader.SubSystem;
        return subsystem == AsmResolver.PE.File.Headers.SubSystem.WindowsGui;
    }

    /// <summary>
    /// Get the PE subsystem type.
    /// </summary>
    public string GetSubsystemName()
    {
        return _peFile.OptionalHeader.SubSystem switch
        {
            AsmResolver.PE.File.Headers.SubSystem.WindowsGui => "Windows GUI",
            AsmResolver.PE.File.Headers.SubSystem.WindowsCui => "Windows Console",
            AsmResolver.PE.File.Headers.SubSystem.Native => "Native",
            AsmResolver.PE.File.Headers.SubSystem.EfiApplication => "EFI Application",
            _ => _peFile.OptionalHeader.SubSystem.ToString()
        };
    }

    /// <summary>
    /// Get section info for a given name.
    /// </summary>
    public SectionInfo? GetSection(string name)
    {
        return _sections.TryGetValue(name, out var section) ? section : null;
    }

    /// <summary>
    /// Get the .text section (or first executable section).
    /// </summary>
    public SectionInfo? GetTextSection()
    {
        // Try common names first
        foreach (var name in new[] { ".text", "CODE", ".code" })
        {
            if (_sections.TryGetValue(name, out var section))
                return section;
        }

        // Fallback: find first executable section
        foreach (var section in _sections.Values)
        {
            if (section.IsExecutable)
                return section;
        }

        return null;
    }

    /// <summary>
    /// Find which section contains a given RVA.
    /// </summary>
    public SectionInfo? GetSectionForRva(uint rva)
    {
        foreach (var section in _sections.Values)
        {
            if (rva >= section.Rva && rva < section.Rva + section.VirtualSize)
                return section;
        }
        return null;
    }

    /// <summary>
    /// Convert RVA to file offset.
    /// </summary>
    public uint? RvaToOffset(uint rva)
    {
        if (rva < _peFile.OptionalHeader.SizeOfHeaders && rva < _rawData.Length)
            return rva;
        foreach (var section in _peFile.Sections)
        {
            uint sectionSize = Math.Max(section.GetPhysicalSize(), section.GetVirtualSize());
            if (rva >= section.Rva && rva < section.Rva + sectionSize)
            {
                uint offsetInSection = rva - section.Rva;
                if (offsetInSection < section.GetPhysicalSize() && section.Offset + offsetInSection < (ulong)_rawData.Length)
                    return (uint)section.Offset + offsetInSection;
                return null;  // Beyond raw data
            }
        }
        return null;
    }

    /// <summary>
    /// Read bytes from file at given RVA.
    /// </summary>
    public byte[]? ReadAtRva(uint rva, int size)
    {
        var offset = RvaToOffset(rva);
        if (offset == null || offset.Value + size > _rawData.Length)
            return null;

        var result = new byte[size];
        Array.Copy(_rawData, offset.Value, result, 0, size);
        return result;
    }

    /// <summary>
    /// Read a 32-bit value at file offset.
    /// </summary>
    public uint ReadUInt32(uint offset)
    {
        return BitConverter.ToUInt32(_rawData, (int)offset);
    }

    /// <summary>
    /// Read a 64-bit value at file offset.
    /// </summary>
    public ulong ReadUInt64(uint offset)
    {
        return BitConverter.ToUInt64(_rawData, (int)offset);
    }

    /// <summary>
    /// Read a signed 32-bit value at file offset.
    /// </summary>
    public int ReadInt32(uint offset)
    {
        return BitConverter.ToInt32(_rawData, (int)offset);
    }

    /// <summary>
    /// Get entry point RVA.
    /// </summary>
    public uint GetEntryPointRva()
    {
        return _peFile.OptionalHeader.AddressOfEntryPoint;
    }

    /// <summary>
    /// Collect relocation references from .reloc table.
    /// </summary>
    public List<Reference> CollectRelocationReferences()
    {
        var references = new List<Reference>();

        if (_peImage.Relocations == null)
            return references;

        foreach (var reloc in _peImage.Relocations)
        {
            if (reloc.Type == RelocationType.HighLow || reloc.Type == RelocationType.Dir64)
            {
                uint rva = reloc.Location.Rva;
                var offset = RvaToOffset(rva);
                if (offset == null) continue;

                uint targetRva;
                int refSize;

                if (reloc.Type == RelocationType.HighLow)
                {
                    uint targetVa = ReadUInt32(offset.Value);
                    targetRva = (uint)(targetVa - ImageBase);
                    refSize = 4;
                }
                else // Dir64
                {
                    ulong targetVa = ReadUInt64(offset.Value);
                    targetRva = (uint)(targetVa - ImageBase);
                    refSize = 8;
                }

                references.Add(new Reference(
                    RefType.AbsReloc,
                    rva,
                    targetRva,
                    refSize,
                    0,
                    refSize
                ));
            }
        }

        return references;
    }

    /// <summary>
    /// Collect .pdata exception directory entries (x64 only).
    /// </summary>
    public List<Reference> CollectPdataReferences()
    {
        var references = new List<Reference>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0 || exceptionDir.Size == 0)
            return references;

        uint pdataRva = exceptionDir.VirtualAddress;
        uint pdataSize = exceptionDir.Size;
        var pdataOffset = RvaToOffset(pdataRva);

        if (pdataOffset == null)
            return references;

        const int entrySize = 12;  // RUNTIME_FUNCTION is 12 bytes
        int numEntries = (int)(pdataSize / entrySize);

        for (int i = 0; i < numEntries; i++)
        {
            uint entryRva = pdataRva + (uint)(i * entrySize);
            uint entryOffset = pdataOffset.Value + (uint)(i * entrySize);

            if (entryOffset + 12 > _rawData.Length)
                break;

            uint beginAddr = ReadUInt32(entryOffset);
            uint endAddr = ReadUInt32(entryOffset + 4);
            uint unwindInfo = ReadUInt32(entryOffset + 8);

            if (beginAddr != 0)
            {
                references.Add(new Reference(
                    RefType.PdataBegin,
                    entryRva,
                    beginAddr,
                    4, 0, 4
                ));
            }

            if (endAddr != 0)
            {
                references.Add(new Reference(
                    RefType.PdataEnd,
                    entryRva + 4,
                    endAddr,
                    4, 0, 4
                ));
            }

            if (unwindInfo != 0)
            {
                references.Add(new Reference(
                    RefType.PdataUnwind,
                    entryRva + 8,
                    unwindInfo,
                    4, 0, 4
                ));
            }
        }

        return references;
    }

    /// <summary>
    /// Collect UNWIND_INFO exception handler RVAs.
    /// </summary>
    public List<Reference> CollectUnwindHandlerReferences()
    {
        var references = new List<Reference>();
        var processedUnwindInfo = new HashSet<uint>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0)
            return references;

        uint pdataRva = exceptionDir.VirtualAddress;
        uint pdataSize = exceptionDir.Size;
        var pdataOffset = RvaToOffset(pdataRva);

        if (pdataOffset == null)
            return references;

        const int entrySize = 12;
        int numEntries = (int)(pdataSize / entrySize);

        const int UNW_FLAG_EHANDLER = 0x1;
        const int UNW_FLAG_UHANDLER = 0x2;

        for (int i = 0; i < numEntries; i++)
        {
            uint entryOffset = pdataOffset.Value + (uint)(i * entrySize);
            if (entryOffset + 12 > _rawData.Length) break;

            uint unwindRva = ReadUInt32(entryOffset + 8);
            if (unwindRva == 0 || processedUnwindInfo.Contains(unwindRva))
                continue;

            processedUnwindInfo.Add(unwindRva);

            var unwindOffset = RvaToOffset(unwindRva);
            if (unwindOffset == null || unwindOffset.Value + 4 > _rawData.Length)
                continue;

            byte versionFlags = _rawData[unwindOffset.Value];
            int flags = (versionFlags >> 3) & 0x1F;
            byte countOfCodes = _rawData[unwindOffset.Value + 2];

            if ((flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) == 0)
                continue;

            // Calculate handler RVA location
            int codesSize = countOfCodes * 2;
            if (codesSize % 4 != 0)
                codesSize += 2;  // Align to DWORD

            uint handlerOffset = unwindOffset.Value + 4 + (uint)codesSize;
            if (handlerOffset + 4 > _rawData.Length)
                continue;

            uint handlerRva = ReadUInt32(handlerOffset);
            uint handlerFieldRva = unwindRva + 4 + (uint)codesSize;

            references.Add(new Reference(
                RefType.UnwindHandler,
                handlerFieldRva,
                handlerRva,
                4, 0, 4
            ));
        }

        return references;
    }

    /// <summary>
    /// Collect export table function RVAs.
    /// </summary>
    public List<Reference> CollectExportReferences()
    {
        var references = new List<Reference>();

        if (_peImage.Exports == null)
            return references;

        var exports = _peImage.Exports;

        // Get the function table RVA
        var exportDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExportDirectory);
        if (exportDir.VirtualAddress == 0)
            return references;

        var exportOffset = RvaToOffset(exportDir.VirtualAddress);
        if (exportOffset == null)
            return references;

        // Read AddressOfFunctions from export directory (at offset 28)
        uint funcTableRva = ReadUInt32(exportOffset.Value + 28);

        int i = 0;
        foreach (var symbol in exports.Entries)
        {
            if (symbol.Address.Rva != 0)
            {
                uint entryRva = funcTableRva + (uint)(i * 4);
                references.Add(new Reference(
                    RefType.ExportRva,
                    entryRva,
                    symbol.Address.Rva,
                    4, 0, 4
                ));
            }
            i++;
        }

        return references;
    }

    /// <summary>
    /// Collect TLS callback addresses.
    /// </summary>
    public List<Reference> CollectTlsReferences()
    {
        var references = new List<Reference>();

        // Read TLS directory manually from PE file
        var tlsDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.TlsDirectory);
        if (tlsDir.VirtualAddress == 0)
            return references;

        var tlsOffset = RvaToOffset(tlsDir.VirtualAddress);
        if (tlsOffset == null)
            return references;

        // TLS directory structure:
        // For x64: AddressOfCallbacks is at offset 24 (8-byte VA)
        uint callbacksVaOffset = tlsOffset.Value + 24;
        if (callbacksVaOffset + 8 > _rawData.Length)
            return references;

        ulong callbacksVa = ReadUInt64(callbacksVaOffset);
        if (callbacksVa == 0)
            return references;

        uint callbacksRva = (uint)(callbacksVa - ImageBase);
        var callbacksOffset = RvaToOffset(callbacksRva);

        if (callbacksOffset == null)
            return references;

        int idx = 0;
        while (true)
        {
            uint cbOffset = callbacksOffset.Value + (uint)(idx * 8);
            if (cbOffset + 8 > _rawData.Length)
                break;

            ulong cbVa = ReadUInt64(cbOffset);
            if (cbVa == 0)
                break;

            uint cbRva = (uint)(cbVa - ImageBase);
            references.Add(new Reference(
                RefType.TlsCallback,
                callbacksRva + (uint)(idx * 8),
                cbRva,
                8, 0, 8
            ));

            idx++;
        }

        return references;
    }

    /// <summary>
    /// Collect CFG information and references.
    /// </summary>
    public (List<Reference> refs, CfgInfo info) CollectCfgReferences()
    {
        var references = new List<Reference>();
        var cfgInfo = new CfgInfo();

        // Check DllCharacteristics for CFG flag
        if (((ushort)_peFile.OptionalHeader.DllCharacteristics & 0x4000) != 0)
            cfgInfo.Enabled = true;

        var loadConfigDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.LoadConfigDirectory);
        if (loadConfigDir.VirtualAddress == 0)
            return (references, cfgInfo);

        var loadConfigOffset = RvaToOffset(loadConfigDir.VirtualAddress);
        if (loadConfigOffset == null)
            return (references, cfgInfo);

        // Read Load Config size
        uint configSize = ReadUInt32(loadConfigOffset.Value);

        // Guard flags at offset 0x90 for 64-bit
        if (configSize >= 0x94)
        {
            uint guardFlagsOffset = loadConfigOffset.Value + 0x90;
            if (guardFlagsOffset + 4 <= _rawData.Length)
            {
                cfgInfo.GuardFlags = ReadUInt32(guardFlagsOffset);
                if ((cfgInfo.GuardFlags & 0x100) != 0)
                    cfgInfo.Instrumented = true;
            }
        }

        // GuardCFCheckFunctionPointer at offset 0x70
        // GuardCFDispatchFunctionPointer at offset 0x78
        // GuardCFFunctionTable at offset 0x80
        // GuardCFFunctionCount at offset 0x88
        if (configSize >= 0x90)
        {
            uint funcTableOffset = loadConfigOffset.Value + 0x80;
            if (funcTableOffset + 8 <= _rawData.Length)
            {
                ulong funcTableVa = ReadUInt64(funcTableOffset);
                if (funcTableVa != 0)
                {
                    cfgInfo.FunctionTableRva = (uint)(funcTableVa - ImageBase);
                }
            }

            // Function count at offset 0x88 (after GuardCFCheckFunctionPointer)
            uint funcCountOffset = loadConfigOffset.Value + 0x88;
            if (funcCountOffset + 8 <= _rawData.Length)
            {
                cfgInfo.FunctionCount = (int)ReadUInt64(funcCountOffset);
            }
        }

        // Collect CFG function table entries
        if (cfgInfo.FunctionTableRva != 0 && cfgInfo.FunctionCount > 0)
        {
            int entrySize = 4 + (int)((cfgInfo.GuardFlags >> 28) & 0xF);

            var tableOffset = RvaToOffset(cfgInfo.FunctionTableRva);
            if (tableOffset != null)
            {
                for (int i = 0; i < cfgInfo.FunctionCount; i++)
                {
                    uint entryOffset = tableOffset.Value + (uint)(i * entrySize);
                    if (entryOffset + 4 > _rawData.Length)
                        break;

                    uint funcRva = ReadUInt32(entryOffset);
                    references.Add(new Reference(
                        RefType.CfgFunction,
                        cfgInfo.FunctionTableRva + (uint)(i * entrySize),
                        funcRva,
                        entrySize, 0, 4
                    ));
                }
            }
        }

        return (references, cfgInfo);
    }

    /// <summary>
    /// Get all function start addresses from .pdata.
    /// </summary>
    public HashSet<uint> GetFunctionStartAddresses()
    {
        var functionStarts = new HashSet<uint>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0)
            return functionStarts;

        var pdataOffset = RvaToOffset(exceptionDir.VirtualAddress);
        if (pdataOffset == null)
            return functionStarts;

        int numEntries = (int)(exceptionDir.Size / 12);

        for (int i = 0; i < numEntries; i++)
        {
            uint entryOffset = pdataOffset.Value + (uint)(i * 12);
            if (entryOffset + 4 > _rawData.Length) break;

            uint beginAddr = ReadUInt32(entryOffset);
            functionStarts.Add(beginAddr);
        }

        return functionStarts;
    }

    /// <summary>
    /// Get function ranges from .pdata as (start, end) tuples in RVA.
    /// </summary>
    public List<(uint StartRva, uint EndRva)> GetFunctionRanges()
    {
        var ranges = new List<(uint, uint)>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0)
            return ranges;

        var pdataOffset = RvaToOffset(exceptionDir.VirtualAddress);
        if (pdataOffset == null)
            return ranges;

        int numEntries = (int)(exceptionDir.Size / 12);

        for (int i = 0; i < numEntries; i++)
        {
            uint entryOffset = pdataOffset.Value + (uint)(i * 12);
            if (entryOffset + 8 > _rawData.Length) break;

            uint beginRva = ReadUInt32(entryOffset);
            uint endRva = ReadUInt32(entryOffset + 4);

            ranges.Add((beginRva, endRva));
        }

        return ranges;
    }

    /// <summary>
    /// Get function ranges from .pdata as (start, end) tuples in VA.
    /// </summary>
    public List<(ulong StartVa, ulong EndVa)> GetFunctionRangesVa()
    {
        var ranges = new List<(ulong, ulong)>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0)
            return ranges;

        var pdataOffset = RvaToOffset(exceptionDir.VirtualAddress);
        if (pdataOffset == null)
            return ranges;

        int numEntries = (int)(exceptionDir.Size / 12);

        for (int i = 0; i < numEntries; i++)
        {
            uint entryOffset = pdataOffset.Value + (uint)(i * 12);
            if (entryOffset + 8 > _rawData.Length) break;

            uint beginRva = ReadUInt32(entryOffset);
            uint endRva = ReadUInt32(entryOffset + 4);

            ranges.Add((ImageBase + beginRva, ImageBase + endRva));
        }

        return ranges;
    }

    /// <summary>
    /// Get UNWIND_INFO regions for exclusion from jump table detection.
    /// </summary>
    public List<(uint StartRva, uint EndRva)> GetUnwindInfoRegions()
    {
        var regions = new List<(uint, uint)>();
        var seenUnwindRvas = new HashSet<uint>();

        var exceptionDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.ExceptionDirectory);
        if (exceptionDir.VirtualAddress == 0)
            return regions;

        var pdataOffset = RvaToOffset(exceptionDir.VirtualAddress);
        if (pdataOffset == null)
            return regions;

        int numEntries = (int)(exceptionDir.Size / 12);

        for (int i = 0; i < numEntries; i++)
        {
            uint entryOffset = pdataOffset.Value + (uint)(i * 12);
            if (entryOffset + 12 > _rawData.Length) break;

            uint unwindRva = ReadUInt32(entryOffset + 8);
            if (unwindRva == 0 || seenUnwindRvas.Contains(unwindRva))
                continue;

            seenUnwindRvas.Add(unwindRva);

            var unwindOffset = RvaToOffset(unwindRva);
            if (unwindOffset == null || unwindOffset.Value + 4 > _rawData.Length)
                continue;

            byte versionFlags = _rawData[unwindOffset.Value];
            byte countOfCodes = _rawData[unwindOffset.Value + 2];
            int flags = (versionFlags >> 3) & 0x1F;

            int codesSize = countOfCodes * 2;
            if (codesSize % 4 != 0)
                codesSize += 2;

            int unwindSize = 4 + codesSize;

            // Add handler if present
            if ((flags & 0x3) != 0)  // EHANDLER or UHANDLER
            {
                unwindSize += 4;  // Handler RVA
                unwindSize += 4;  // At least FuncInfo RVA
            }
            else if ((flags & 0x4) != 0)  // CHAININFO
            {
                unwindSize += 12;  // Chained RUNTIME_FUNCTION
            }

            regions.Add((unwindRva, unwindRva + (uint)unwindSize));
        }

        return regions;
    }

    /// <summary>
    /// Check if relocations are stripped.
    /// </summary>
    public bool IsRelocsStripped()
    {
        var relocDir = _peFile.OptionalHeader.GetDataDirectory(DataDirectoryIndex.BaseRelocationDirectory);
        bool hasRelocs = relocDir.VirtualAddress != 0 && relocDir.Size > 8;
        bool relocsStripped = ((ushort)_peFile.FileHeader.Characteristics & 0x1) != 0;
        return !hasRelocs || relocsStripped;
    }

    /// <summary>
    /// Find code caves in sections.
    /// </summary>
    public List<CodeCave> FindCodeCaves(int minSize = 16)
    {
        var caves = new List<CodeCave>();

        foreach (var section in _peFile.Sections)
        {
            var chars = (uint)section.Characteristics;
            if ((chars & 0x20000000) == 0 && (chars & 0x40000000) == 0)
                continue;  // Not executable or readable

            string name = section.Name ?? "";
            uint sectionRva = section.Rva;
            var sectionData = section.ToArray();

            int? caveStart = null;
            for (int i = 0; i < sectionData.Length; i++)
            {
                bool isPadding = sectionData[i] == 0x00 || sectionData[i] == 0xCC;
                if (isPadding)
                {
                    caveStart ??= i;
                }
                else
                {
                    if (caveStart != null)
                    {
                        int caveSize = i - caveStart.Value;
                        if (caveSize >= minSize)
                        {
                            caves.Add(new CodeCave
                            {
                                Rva = sectionRva + (uint)caveStart.Value,
                                Size = caveSize,
                                SectionName = name,
                                FileOffset = (uint)section.Offset + (uint)caveStart.Value
                            });
                        }
                        caveStart = null;
                    }
                }
            }

            // Check cave at end
            if (caveStart != null)
            {
                int caveSize = sectionData.Length - caveStart.Value;
                if (caveSize >= minSize)
                {
                    caves.Add(new CodeCave
                    {
                        Rva = sectionRva + (uint)caveStart.Value,
                        Size = caveSize,
                        SectionName = name,
                        FileOffset = (uint)section.Offset + (uint)caveStart.Value
                    });
                }
            }
        }

        // Sort by size descending
        caves.Sort((a, b) => b.Size.CompareTo(a.Size));
        return caves;
    }
}
