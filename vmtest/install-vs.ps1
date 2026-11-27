$ErrorActionPreference = 'Stop'
$dir = 'C:\C2H6O'
Start-Transcript -Path "$dir\install-vs.log" -Append
Write-Host 'VS_BUILD_TOOLS_INSTALL_START'
$p = Start-Process -FilePath "$dir\vs_buildtools.exe" -ArgumentList '--quiet --wait --norestart --nocache --installPath C:\VS2022 --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended' -PassThru -Wait
Write-Host "VS_BUILD_TOOLS_EXIT $($p.ExitCode)"
Stop-Transcript
