param(
    [string]$InstallRoot = "C:\Program Files\C2H6O"
)

$ErrorActionPreference = "Stop"
$eicar = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
$downloads = Join-Path $env:USERPROFILE "Downloads"
$sample = Join-Path $downloads "c2h6o-eicar-test.exe"

New-Item -ItemType Directory -Force -Path $downloads | Out-Null
Set-Content -LiteralPath $sample -Value $eicar -Encoding Ascii
Write-Host "sample created: $sample"

# The driver must deny FILE_EXECUTE before the loader runs. Windows will also
# reject this text file as an invalid image, so check the service log for the
# C2H6O blocked event and the signature/Defender verdict.
$proc = Start-Process -FilePath $sample -PassThru -ErrorAction SilentlyContinue
if ($proc) { try { $proc.WaitForExit(5000) | Out-Null } catch {} }

Start-Sleep -Seconds 12
$log = "C:\C2H6O\data\service.log"
if (Test-Path $log) {
    Write-Host "--- service.log tail ---"
    Get-Content -LiteralPath $log -Tail 40
    $blocked = Select-String -LiteralPath $log -Pattern "analyzing|blocked|local_signature|dangerous" -SimpleMatch
    if (-not $blocked) { Write-Host "WARN: no block/signature line found"; exit 1 }
} else {
    Write-Host "WARN: service.log not found"; exit 1
}

if (Test-Path -LiteralPath $sample) {
    Write-Host "WARN: sample still exists; check block mode and driver instance"
    exit 1
}

Write-Host "PASS: sample was blocked and removed/quarantined"
