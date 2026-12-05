# 良性脚本：只写一个临时文本、列几个进程。
# 用来验证真机沙箱不会把正常软件判成恶意（误报回归用例）。
$ErrorActionPreference = 'SilentlyContinue'
Write-Output 'hello from sandbox'
$note = Join-Path $env:TEMP 'note.txt'
Set-Content -Path $note -Value 'c2h6o sandbox benign probe'
Get-Process | Select-Object -First 3 | ForEach-Object { Write-Output $_.ProcessName }
Add-Type -AssemblyName System.Windows.Forms -ErrorAction SilentlyContinue
Write-Output 'done'
