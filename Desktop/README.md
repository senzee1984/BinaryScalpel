# BinaryScalpel Desktop

The desktop application is the main interface. See the [root README](../README.md) for setup, publishing, the three insertion methods, PIC templates, validation commands, and limitations.

~~~powershell
dotnet run --project Desktop/BinaryScalpel.Desktop.csproj -c Release -- --file C:/samples/example.exe --dark
~~~

Version 0.2.1 includes a compact report summary, Method 1 with configurable section names, Method 2 with selectable code-cave candidates, and a NASM-based PIC editor. Placement statistics and reports follow the selected method. The version label identifies the desktop build; its tooltip identifies the loaded engine module. Update the complete build directory to avoid mixing old and new assemblies.

Analysis runs in the background. Reference discovery is cached per document, unwind exclusions are indexed, and table updates are batched. Export hashes the source as a stream, writes the prepared candidate asynchronously, and replaces the selected destination only after the temporary write completes. The original input path is never an allowed export destination.
