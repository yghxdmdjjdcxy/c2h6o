# Windows build — C2H6O observation minifilter

> Test VM only. The driver is observation-only and does not block I/O.

## Toolchain

| Item | Value |
|---|---|
| OS | Windows 10 22H2 / Windows 11 x64 |
| VS | Visual Studio 2022, Desktop development with C++ |
| SDK | Windows SDK 10.0.26100 |
| WDK | WDK 10.0.26100 (must match SDK build number) |
| Platform | x64 |

## Build in Visual Studio

1. Open `driver/C2H6O.sln`.
2. Select `Release | x64`.
3. Build `C2H6O` (driver) and `C2H6O_Consumer` (console).
4. Expected outputs:
   - `driver/build/x64/Release/C2H6O.sys`
   - `driver/build/x64/Release/C2H6O.inf`
   - `driver/tools/build/x64/Release/C2H6O_Consumer.exe`

## Build from a VS developer prompt

```bat
msbuild driver\C2H6O.vcxproj /m /p:Configuration=Release /p:Platform=x64
msbuild driver\tools\C2H6O_Consumer.vcxproj /m /p:Configuration=Release /p:Platform=x64
```

## CI

`.github/workflows/windows-driver-build.yml` installs SDK/WDK 26100 on a
`windows-2022` runner, builds both projects, and uploads the three artifacts.

## Test signing and load

Use the isolated test VM's existing test-signing setup. Do not enable test
signing on a shared or production machine.

```bat
:: 1. copy C2H6O.sys to %SystemRoot%\System32\drivers
:: 2. create the service and altitude registry keys (or install the INF)
sc create C2H6O type= filesystem start= demand error= normal ^
  binPath= "C:\Windows\System32\drivers\C2H6O.sys" group= "FSFilter Anti-Virus"
reg add "HKLM\SYSTEM\CurrentControlSet\Services\C2H6O\Instances" /v DefaultInstance /t REG_SZ /d "C2H6O Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\C2H6O\Instances\C2H6O Instance" /v Altitude /t REG_SZ /d "321000" /f

fltmc load C2H6O
fltmc filters
fltmc instances
```

The service must be signed for the test VM. Sign with the VM's test certificate
using `signtool`; do not disable driver signature enforcement globally.

## Verify events

```bat
C2H6O_Consumer.exe
```

In another elevated prompt:

```bat
mkdir C:\C2H6O\probe
echo hello > C:\C2H6O\probe\a.txt
ren C:\C2H6O\probe\a.txt b.txt
del C:\C2H6O\probe\b.txt
```

Expected consumer output includes `kind=file_write` for create/write/rename and
`kind=file_delete` for delete, with `object=C:\C2H6O\probe\...`.

## Unload

```bat
fltmc unload C2H6O
sc delete C2H6O
```
