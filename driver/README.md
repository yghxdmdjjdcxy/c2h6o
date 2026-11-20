# driver/ — observation-only minifilter MVP

> Status: **implemented and ready for the Windows/WDK build**. It is an
> observation-only minifilter: it registers, attaches, emits events, and never
> blocks or modifies I/O.

## What is here

| File | Role |
|---|---|
| `c2h6o_event.h` | v1=624 / v2=912 fixed-size event ABI; compile-time layout assertions |
| `c2h6o_interface.h` | cross-platform contract header; no WDK types |
| `c2h6o_driver.c` | real minifilter: `FltRegisterFilter`, port, `FltStartFiltering`, create/write/setinfo pre-op callbacks, `FltSendMessage` |
| `c2h6o_sha256.c/.h` | shared SHA-256 for optional command-line hashing; not used on the file callback hot path |
| `C2H6O.vcxproj` | VS 2022 / WDK driver project (x64 Release) |
| `C2H6O.sln` | driver + consumer solution |
| `tools/c2h6o_consumer_win.c` | user-mode consumer; `FilterConnectCommunicationPort` + `FilterGetMessage` |
| `tools/C2H6O_Consumer.vcxproj` | MSVC console project, links `fltlib.lib` |
| `C2H6O.inf` | minifilter INF with altitude `321000`, dependency `FltMgr` |
| `sign-test.ps1` | test-VM self-signed certificate + `signtool` signing |
| `load-test.ps1` | test-VM service install, `fltmc load`, probe files, event capture |
| `build-windows.md` | Windows build and load checklist |

## Event semantics

The minifilter observes:

- `IRP_MJ_CREATE` → `FILE_WRITE` kind + flag `C2H6O_FLAG_FILE_CREATE (0x10)`
- `IRP_MJ_WRITE` → `FILE_WRITE` kind, no extra flag
- `IRP_MJ_SET_INFORMATION`:
  - `FileDispositionInformation` → `FILE_DELETE` + flag `C2H6O_FLAG_FILE_SETINFO (0x20)`
  - `FileRenameInformation` / `FileRenameInformationEx` → `FILE_WRITE` + `SETINFO | RENAME (0x20 | 0x40)`

`pid` and `subject` identify the requesting process; `object` is the normalized
file path as UTF-8. `seq` is monotonic; `timestamp_100ns` is relative to driver
load. `flags` bits 0x10–0x40 are additive and ignored by older consumers.

## Deliberate limits

- No blocking, no content inspection, no quarantine, no self-protection.
- Events at `IRQL > APC_LEVEL` are counted as dropped rather than queued.
- Communication port has one consumer slot; a second connection is rejected by
  `FltCreateCommunicationPort(..., MaxConnections=1)`.
- `FltSendMessage` uses a zero timeout so a missing consumer never stalls I/O.

## Build

Windows 10/11 x64 test machine, VS 2022 with C++ workload, matching Windows
SDK + WDK (26100). Open `driver/C2H6O.sln`, build `Release|x64`; the CI
workflow `.github/workflows/windows-driver-build.yml` does the same on a
Windows runner and uploads `C2H6O.sys`, `C2H6O.inf`, and the consumer.

## Load / verify (test VM only)

See `build-windows.md` and `docs/windows-testbed-onboarding.md`. Short form:

```bat
fltmc load C2H6O
fltmc filters
C2H6O_Consumer.exe
```

Then create/write/rename/delete a file under `C:\C2H6O\probe` and confirm the
consumer prints `seq=... kind=file_write/file_delete ... object=...`.
