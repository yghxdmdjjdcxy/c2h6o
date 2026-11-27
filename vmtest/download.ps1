$ErrorActionPreference = 'Stop'
$dir = 'C:\C2H6O'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Start-Transcript -Path "$dir\download.log" -Append
$ProgressPreference = 'SilentlyContinue'
$urls = @{
  'vs_buildtools.exe' = 'https://aka.ms/vs/17/release/vs_buildtools.exe'
  'winsdksetup.exe'   = 'https://go.microsoft.com/fwlink/?linkid=2338977'
  'wdksetup.exe'      = 'https://go.microsoft.com/fwlink/?linkid=2335869'
}
foreach ($name in $urls.Keys) {
  $dest = Join-Path $dir $name
  if (-not (Test-Path $dest)) {
    Write-Host "DOWNLOAD $name"
    Invoke-WebRequest -Uri $urls[$name] -OutFile $dest -UseBasicParsing
  }
}
Get-ChildItem $dir | Select-Object Name,Length,LastWriteTime | Format-Table -AutoSize
Stop-Transcript
