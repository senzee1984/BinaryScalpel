using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using BinaryScalpel.Core;

namespace BinaryScalpel.Desktop.Services;

public sealed record ImportedApi(string Dll, string Name, uint IatRva, string Symbol);
public static class PicAssembler
{
    public static async Task<(byte[] Bytes, uint Rva)> CompileForEditAsync(BinaryDocument document, string source,
        InsertionMethod method, uint insertion, CancellationToken token, string? sectionName = null, uint? caveRva = null)
    {
        int restoredSize = method == InsertionMethod.InPlace ? 0 : TrampolineService.ReadHook(document, insertion, token).OverwriteSize;
        uint origin = method == InsertionMethod.InPlace ? insertion : 0;
        for (int pass = 0; pass < 4; pass++)
        {
            byte[] bytes = await AssembleAsync(document, source, origin, token);
            uint target = method == InsertionMethod.InPlace ? insertion :
                await Task.Run(() => checked(PlacementService.Locate(document, method, bytes.Length, token, sectionName, caveRva, insertion).Rva + (uint)restoredSize), token);
            if (target == origin) return (bytes, origin);
            origin = target;
        }
        throw new InvalidOperationException("Assembly size and placement did not converge. Avoid origin-dependent TIMES or alignment expressions.");
    }

    public static string FindNasm()
    {
        string? configured = Environment.GetEnvironmentVariable("BINARYSCALPEL_NASM");
        if (!string.IsNullOrWhiteSpace(configured) && File.Exists(configured)) return Path.GetFullPath(configured);
        foreach (string path in new[] { Path.Combine(AppContext.BaseDirectory, "tools", "nasm.exe"), Path.Combine(AppContext.BaseDirectory, "nasm.exe") })
            if (File.Exists(path)) return path;
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            string path = Path.Combine(dir.FullName, "Tools", "nasm", "nasm-3.01", "nasm.exe");
            if (File.Exists(path)) return path;
        }
        foreach (string dir in (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator))
        {
            string path = Path.Combine(dir.Trim('"'), OperatingSystem.IsWindows() ? "nasm.exe" : "nasm");
            if (File.Exists(path)) return path;
        }
        throw new InvalidOperationException("NASM was not found. Place nasm.exe in the app's tools folder, or set BINARYSCALPEL_NASM to its full path.");
    }

    public static IReadOnlyList<ImportedApi> Imports(BinaryDocument document)
    {
        var result = new List<ImportedApi>();
        var pe = document.Analyzer;
        var directory = pe.PeFile.OptionalHeader.GetDataDirectory(AsmResolver.PE.File.Headers.DataDirectoryIndex.ImportDirectory);
        if (directory.VirtualAddress == 0) return result;
        byte[] data = pe.RawData;
        int Offset(uint rva, int length)
        {
            uint? offset = pe.RvaToOffset(rva);
            if (offset is null || (ulong)offset + (uint)length > (ulong)data.Length) throw new InvalidOperationException("Malformed import table.");
            return checked((int)offset);
        }
        string ReadString(uint rva)
        {
            int at = Offset(rva, 1), end = Array.IndexOf(data, (byte)0, at, Math.Min(512, data.Length - at));
            if (end < 0) throw new InvalidOperationException("Unterminated import name.");
            return Encoding.ASCII.GetString(data, at, end - at);
        }
        var symbols = new HashSet<string>();
        for (uint i = 0; i + 20 <= directory.Size && i < 20 * 4096; i += 20)
        {
            int d = Offset(checked(directory.VirtualAddress + i), 20);
            uint names = BitConverter.ToUInt32(data, d), name = BitConverter.ToUInt32(data, d + 12), iat = BitConverter.ToUInt32(data, d + 16);
            if (name == 0 && iat == 0) break;
            if (names == 0) continue; // Bound IATs are not import-name tables.
            string dll = ReadString(name);
            for (uint n = 0; n < 65536; n++)
            {
                ulong value = BitConverter.ToUInt64(data, Offset(checked(names + n * 8), 8));
                if (value == 0) break;
                if ((value & (1UL << 63)) != 0) continue;
                string function = ReadString(checked((uint)value + 2));
                string symbol = "IAT_" + Regex.Replace(function, "[^a-zA-Z0-9_]", "_");
                if (!symbols.Add(symbol)) continue;
                uint slot = checked(iat + n * 8); Offset(slot, 8);
                result.Add(new(dll, function, slot, symbol));
            }
        }
        return result;
    }

    public static async Task<byte[]> AssembleAsync(BinaryDocument document, string source, uint rva, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(source) || source.Length > 1024 * 1024) throw new ArgumentException("Enter assembly source (up to 1 MB).");
        string nasm = FindNasm();
        string directory = Path.Combine(Path.GetTempPath(), "BinaryScalpel-asm-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        try
        {
            string input = Path.Combine(directory, "payload.asm"), output = Path.Combine(directory, "payload.bin");
            var header = new StringBuilder($"BITS 64\ndefault rel\n%define BS_ORIGIN 0x{rva:X}\nORG BS_ORIGIN\n");
            foreach (var api in Imports(document)) header.AppendLine($"%define {api.Symbol} 0x{api.IatRva:X}");
            header.AppendLine("%line 1+1 editor.asm");
            await File.WriteAllTextAsync(input, header + source, token);
            var start = new ProcessStartInfo(nasm) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardError = true, RedirectStandardOutput = true, WorkingDirectory = directory };
            foreach (string arg in new[] { "-f", "bin", "-o", output, input }) start.ArgumentList.Add(arg);
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start NASM.");
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
            timeout.CancelAfter(TimeSpan.FromSeconds(15));
            Task<string> errors = process.StandardError.ReadToEndAsync(), stdout = process.StandardOutput.ReadToEndAsync();
            try { await process.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                if (!process.HasExited) process.Kill(true);
                await process.WaitForExitAsync(CancellationToken.None);
                if (token.IsCancellationRequested) throw;
                throw new InvalidOperationException("Assembly exceeded the 15-second time limit.");
            }
            string diagnostic = await errors; await stdout;
            if (process.ExitCode != 0) throw new InvalidOperationException(diagnostic.Length > 4000 ? diagnostic[..4000] : diagnostic.Trim());
            if (!File.Exists(output) || new FileInfo(output).Length is <= 0 or > 16 * 1024 * 1024)
                throw new InvalidOperationException("Assembly must produce between 1 and 16,777,216 bytes.");
            return await File.ReadAllBytesAsync(output, token);
        }
        finally { Directory.Delete(directory, true); }
    }

    public static string Template(BinaryDocument document, bool messageBox)
    {
        var imports = Imports(document);
        bool Has(string name) => imports.Any(a => a.Name == name);
        string body = "    ; Add your code here. RBX is the current image base.\n    nop\n";
        string data = "";
        if (messageBox)
        {
            string call;
            if (Has("MessageBoxA")) call = "    mov r11d, IAT_MessageBoxA\n    mov rax, [rbx+r11]\n";
            else if (Has("LoadLibraryA") && Has("GetProcAddress")) call = "    lea rcx, [rel dll_name]\n    mov r11d, IAT_LoadLibraryA\n    call [rbx+r11]\n    test rax, rax\n    jz restore_state\n    mov rcx, rax\n    lea rdx, [rel api_name]\n    mov r11d, IAT_GetProcAddress\n    call [rbx+r11]\n    test rax, rax\n    jz restore_state\n";
            else throw new InvalidOperationException("This template needs MessageBoxA, or both LoadLibraryA and GetProcAddress, in this PE's normal import table. Use the aligned template for other images.");
            body = call + "    xor ecx, ecx\n    lea rdx, [rel message]\n    lea r8, [rel caption]\n    xor r9d, r9d\n    call rax\n";
            data = "    jmp payload_end\ndll_name: db 'user32.dll', 0\napi_name: db 'MessageBoxA', 0\nmessage: db 'Hello from BinaryScalpel', 0\ncaption: db 'PIC demo', 0\npayload_end:\n";
        }
        string[] registers = ["rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
        var code = new StringBuilder("; NASM x64. BITS/ORG/IAT symbols are supplied by the editor.\n; Restores GPRs, flags and XMM0-5; falls through to original code.\n; Do not add RET. No unwind metadata is generated.\n    pushfq\n");
        foreach (string register in registers) code.AppendLine($"    push {register}");
        code.AppendLine("    mov rbp, rsp\n    and rsp, -16\n    sub rsp, 128 ; 32-byte shadow space + 6 XMM registers");
        for (int i = 0; i < 6; i++) code.AppendLine($"    movdqu [rsp+{32 + i * 16}], xmm{i}");
        code.AppendLine("    cld\n    lea rbx, [rel $$]\n    mov r11d, BS_ORIGIN\n    sub rbx, r11 ; ASLR-aware image base");
        code.Append(body).AppendLine("restore_state:");
        for (int i = 0; i < 6; i++) code.AppendLine($"    movdqu xmm{i}, [rsp+{32 + i * 16}]");
        code.AppendLine("    mov rsp, rbp");
        foreach (string register in registers.Reverse()) code.AppendLine($"    pop {register}");
        code.AppendLine("    popfq").Append(data);
        return code.ToString();
    }
}
