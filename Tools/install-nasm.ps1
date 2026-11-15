$ErrorActionPreference = 'Stop'
$nasmDirectory = Join-Path $PSScriptRoot 'nasm'
$archive = Join-Path $nasmDirectory 'nasm.zip'
New-Item -ItemType Directory -Force -Path $nasmDirectory | Out-Null
Invoke-WebRequest -Uri 'https://www.nasm.us/pub/nasm/releasebuilds/3.01/win64/nasm-3.01-win64.zip' -OutFile $archive
$expected = 'E0BA5157007ABC7B1A65118A96657A961DDF55F7E3F632EE035366DFCE039CA4'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $expected) {
    throw 'NASM archive checksum mismatch. Nothing was extracted.'
}
Expand-Archive -LiteralPath $archive -DestinationPath $nasmDirectory -Force
Write-Host 'NASM 3.01 is ready. Rebuild or publish to include it and its license in the app tools folder.'
