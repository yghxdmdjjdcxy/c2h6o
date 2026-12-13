param(
    [string]$Configuration = 'Release',
    [string]$Output = 'installer\stage\rescue'
)
$ErrorActionPreference = 'Stop'
$project = 'tools\C2H6O.AlcoholSword\C2H6O.AlcoholSword.csproj'
New-Item -ItemType Directory -Path $Output -Force | Out-Null
dotnet publish $project -c $Configuration -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
    -p:EnableWindowsTargeting=true -o $Output
if ($LASTEXITCODE -ne 0) { throw "alcohol sword publish failed: $LASTEXITCODE" }
Get-ChildItem $Output | Select-Object Name,Length | Format-Table -AutoSize
