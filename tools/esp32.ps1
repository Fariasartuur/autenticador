param(
    [ValidateSet('build', 'upload', 'monitor')][string]$Action = 'build',
    [string]$Port = ''
)
$ErrorActionPreference = 'Stop'
$project = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$python = Join-Path $project '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $python)) { throw 'Crie a .venv e instale PlatformIO conforme README.md.' }
if (-not ('IoTShortPath' -as [type])) {
    Add-Type @'
using System.Text;
using System.Runtime.InteropServices;
public static class IoTShortPath {
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    public static extern uint GetShortPathName(string path, StringBuilder output, uint length);
}
'@
}
function Short-AsciiPath([string]$Path) {
    $buffer = New-Object System.Text.StringBuilder 4096
    $n = [IoTShortPath]::GetShortPathName($Path, $buffer, 4096)
    if ($n -eq 0 -or $n -ge 4096 -or $buffer.ToString() -match '[^\x00-\x7F]') {
        throw 'Este volume nao fornece caminho curto ASCII. Mova o projeto para uma pasta sem acentos, por exemplo C:\IoT\autenticador.'
    }
    return $buffer.ToString()
}
# O GCC Xtensa desta versao nao aceita caminhos com acentos no Windows.
$core = Join-Path $project '.platformio-core'
New-Item -ItemType Directory -Force -Path $core | Out-Null
$env:PLATFORMIO_CORE_DIR = Short-AsciiPath $core
$firmware = Short-AsciiPath (Join-Path $project 'firmware')
if ($Action -eq 'monitor') {
    $arguments = @('-m','platformio','device','monitor','-b','115200')
    if ($Port) { $arguments += @('--port',$Port) }
} else {
    $arguments = @('-m','platformio','run','-d',$firmware)
    if ($Action -eq 'upload') { $arguments += @('-t','upload') }
    if ($Port) { $arguments += @('--upload-port',$Port) }
}
& $python @arguments
if ($LASTEXITCODE -ne 0) { throw "PlatformIO terminou com codigo $LASTEXITCODE" }
