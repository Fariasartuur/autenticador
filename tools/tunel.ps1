param([switch]$Parar)
$ErrorActionPreference='Stop'
$project=Split-Path -Parent $PSScriptRoot
$binary=Join-Path $PSScriptRoot 'cloudflared.exe'
$pidFile=Join-Path $project '.tunel.pid'
$log=Join-Path $project 'tunel.log'
if ($Parar) {
    if (Test-Path -LiteralPath $pidFile) {
        $tunnelPid=[int](Get-Content -LiteralPath $pidFile)
        $proc=Get-Process -Id $tunnelPid -ErrorAction SilentlyContinue
        if ($proc -and $proc.Path -eq $binary) { Stop-Process -Id $tunnelPid }
        Remove-Item -LiteralPath $pidFile
    }
    Write-Output 'Tunel encerrado.'
    exit
}
if (!(Test-Path -LiteralPath $binary)) { throw 'Instale cloudflared.exe oficial nesta pasta tools primeiro.' }
if (Test-Path -LiteralPath $pidFile) {
    $proc=Get-Process -Id ([int](Get-Content -LiteralPath $pidFile)) -ErrorAction SilentlyContinue
    if ($proc -and $proc.Path -eq $binary) { throw 'O tunel ja esta em execucao. Consulte tunel.log.' }
}
$tcp=New-Object Net.Sockets.TcpClient
try { $tcp.Connect('127.0.0.1',8001) } finally { $tcp.Dispose() }
$proc=Start-Process -FilePath $binary -ArgumentList @('tunnel','--url','http://127.0.0.1:8001','--protocol','http2','--no-autoupdate') -WindowStyle Hidden -PassThru -RedirectStandardError $log -RedirectStandardOutput (Join-Path $project 'tunel-out.log')
Set-Content -LiteralPath $pidFile -Value $proc.Id
Write-Output 'Tunel iniciado. O endereco HTTPS aparecera em tunel.log. Para encerrar: tools/tunel.ps1 -Parar'
