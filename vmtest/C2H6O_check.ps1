$ErrorActionPreference = 'Continue'
$out = 'C:\C2H6O\check.txt'
New-Item -ItemType Directory -Force -Path 'C:\C2H6O' | Out-Null
function W($k,$v){ Add-Content -Path $out -Value ("[{0}] {1}" -f $k,$v) }
Remove-Item $out -ErrorAction SilentlyContinue
W 'TIME' (Get-Date -Format s)
W 'HOST' (hostname)
W 'USER' (whoami)
try { $os=Get-CimInstance Win32_OperatingSystem; W 'OS' ($os.Caption + ' | ' + $os.Version + ' | Build ' + $os.BuildNumber); W 'RAM_GB' ([math]::Round($os.TotalVisibleMemorySize/1MB,2)) } catch { W 'OS_ERR' $_.Exception.Message }
try { $cs=Get-CimInstance Win32_ComputerSystem; W 'MODEL' ($cs.Manufacturer + ' ' + $cs.Model); W 'ARCH' $cs.SystemType } catch { W 'CS_ERR' $_.Exception.Message }
try { $d=Get-PSDrive C; W 'C_FREE_GB' ([math]::Round($d.Free/1GB,2)) } catch { W 'C_ERR' $_.Exception.Message }
W 'VS2022_DIR' (Test-Path 'C:\Program Files (x86)\Microsoft Visual Studio\2022')
W 'WDK_DIR' (Test-Path 'C:\Program Files (x86)\Windows Kits\10')
W 'MSBUILD' ((Get-Command msbuild -ErrorAction SilentlyContinue).Source)
W 'CL' ((Get-Command cl -ErrorAction SilentlyContinue).Source)
W 'SIGNTOOL' ((Get-Command signtool -ErrorAction SilentlyContinue).Source)
W 'FLTMC' ((Get-Command fltmc -ErrorAction SilentlyContinue).Source)
W 'WINGET' ((Get-Command winget -ErrorAction SilentlyContinue).Source)
try { $b = bcdedit /enum '{current}' 2>&1 | Out-String; W 'TESTSIGNING_LINE' (($b -split "`n" | Where-Object {$_ -match 'testsigning'}) -join ' ') } catch { W 'BCD_ERR' $_.Exception.Message }
try { W 'SECUREBOOT' (Confirm-SecureBootUEFI) } catch { W 'SECUREBOOT_ERR' $_.Exception.Message }
W 'NET' ((Test-NetConnection -ComputerName 'learn.microsoft.com' -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)
Write-Host "CHECK_DONE $out"
Get-Content $out
