C2H6O 0.2.2 — build & install notes

1. Requirements
   - Windows 10 x64 22H2 or later
   - Test signing enabled for the test-signed driver:
       bcdedit /set testsigning on
       reboot
   - Sandboxie-Plus installed if you want automatic sandboxing
   - Inno Setup 7 (64-bit ISCC recommended)

2. Build the installer from this folder
   - Make sure installer\stage contains:
       stage\driver\C2H6O.sys
       stage\driver\C2H6O.inf
       stage\driver\C2H6O-test.cer
       stage\service\...
       stage\gui\...
   - Run:
       "C:\Program Files\Inno Setup 7\ISCC.exe" installer\c2h6o.iss
     or double-click build-installer.bat
   - Output: dist\installer\C2H6O-Setup-0.2.2.exe

3. Install
   - Run C2H6O-Setup-0.2.2.exe as administrator.
   - The installer installs the test certificate (optional task), loads the
     minifilter via FltMgr, registers the `C2H6OAgent` Windows service, and
     starts the GUI.
   - Default mode is audit. Switch to block in Settings only after confirming
     the driver is connected and the event stream is live.

4. Uninstall
   - Use Apps & Features or the Start menu uninstall shortcut.
   - The uninstaller stops the policy service, unloads the minifilter, then
     deletes the service. It never deletes the driver service key while the
     filter is loaded.
   - Quarantine and logs under C:\C2H6O are intentionally kept. Delete them
     manually after reviewing.

5. Important
   - This is a test-signed MVP, not a production-signed driver.
   - Sandboxie-Plus is not a hardened malware sandbox. Run unknown samples only
     inside a disposable VM snapshot.
   - Do not run automatic analysis on a production host.
