$ErrorActionPreference = "Continue"

function Section($name) { Write-Host ""; Write-Host "=== $name ===" }

Section "Driver"
fltmc filters | Select-String "C2H6O"
fltmc instances | Select-String "C2H6O"
sc.exe query C2H6O

Section "Policy task"
schtasks.exe /query /tn "C2H6O Policy" /v /fo LIST | Select-String "Status|Task To Run|Run As User|Schedule Type"

Section "Policy pipe"
try {
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream -ArgumentList ".", "C2H6OControl", ([System.IO.Pipes.PipeDirection]::InOut)
    $pipe.Connect(2000)
    $writer = New-Object System.IO.StreamWriter -ArgumentList $pipe
    $writer.AutoFlush = $true
    $writer.WriteLine('{"cmd":"ping"}')
    $reader = New-Object System.IO.StreamReader -ArgumentList $pipe
    Write-Host $reader.ReadLine()
    $pipe.Dispose()
} catch {
    Write-Host "PIPE_FAIL: $($_.Exception.Message)"
}

Section "Components"
$paths = @(
    "C:\Program Files\C2H6O\C2H6O.UI.exe",
    "C:\Program Files\C2H6O\service\C2H6O.Service.exe",
    "C:\Program Files\C2H6O\driver\C2H6O.sys",
    "C:\Program Files\Sandboxie-Plus\Start.exe",
    "C:\Program Files\Windows Defender\MpCmdRun.exe"
)
foreach ($p in $paths) {
    if (Test-Path -LiteralPath $p) {
        $v = (Get-Item -LiteralPath $p).VersionInfo.FileVersion
        Write-Host ("OK   {0}  {1}" -f $p, $v)
    } else {
        Write-Host ("MISS {0}" -f $p)
    }
}

Section "Logs"
foreach ($log in @("C:\C2H6O\install-driver.log", "C:\C2H6O\data\service.log", "C:\C2H6O\data\ui.log")) {
    Write-Host "--- $log ---"
    if (Test-Path -LiteralPath $log) { Get-Content -LiteralPath $log -Tail 15 } else { Write-Host "missing" }
}
