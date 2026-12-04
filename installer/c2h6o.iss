; C2H6O installer — Inno Setup 7 (ISCC 7.x, x64 edition recommended)
; Build from repo root with:
;   "C:\Program Files\Inno Setup 7\ISCC.exe" installer\c2h6o.iss
;
; Required staging layout (created by the CI workflow or build-installer.ps1):
;   installer\stage\driver\C2H6O.sys
;   installer\stage\driver\C2H6O.inf
;   installer\stage\driver\C2H6O-test.cer
;   installer\stage\service\...
;   installer\stage\gui\...

#define MyAppName "C2H6O"
#define MyAppVersion "0.4.1"
#define MyAppPublisher "C2H6O Project"
#define MyAppId "{{7E2A3B2D-6C2F-4D6A-9A5E-3B7C1D9E4F20}"

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\C2H6O
DefaultGroupName=C2H6O
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir=..\dist\installer
OutputBaseFilename=C2H6O-Setup-{#MyAppVersion}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\gui\C2H6O.UI.exe
UninstallDisplayName={#MyAppName} {#MyAppVersion}
SetupLogging=yes
CloseApplications=no
RestartApplications=no
ChangesAssociations=no
UsePreviousAppDir=yes

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked
Name: "startup"; Description: "登录时自动启动 C2H6O 防护中心"; GroupDescription: "附加任务："
Name: "sandboxie"; Description: "安装内置 Sandboxie-Plus 1.19.1（仅在未检测到时）"; GroupDescription: "依赖组件："
Name: "driver"; Description: "我需要驱动及防护（自动开启测试模式，重启后安装内核驱动）"; GroupDescription: "防护模式："; Flags: unchecked
Name: "installcert"; Description: "安装 C2H6O 测试证书（驱动模式会自动安装）"; GroupDescription: "测试签名："; Flags: unchecked

[Files]
Source: "stage\driver\C2H6O.sys"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "stage\driver\C2H6ODiskGuard.sys"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "stage\driver\C2H6O.inf"; DestDir: "{app}\driver"; Flags: ignoreversion
Source: "stage\driver\C2H6O-test.cer"; DestDir: "{app}\driver"; Flags: ignoreversion skipifsourcedoesntexist
Source: "stage\signatures\*"; DestDir: "{app}\signatures"; Flags: ignoreversion
Source: "stage\rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion skipifsourcedoesntexist
Source: "stage\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "stage\gui\*"; DestDir: "{app}\gui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "scripts\*.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "vendor\Sandboxie-Plus-x64-v1.19.1.exe"; DestDir: "{tmp}"; Flags: dontcopy
Source: "vendor\GPL-3.0.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-build.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"
Name: "{group}\卸载 C2H6O"; Filename: "{uninstallexe}"
Name: "{autodesktop}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"; Tasks: desktopicon
Name: "{userstartup}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"; Tasks: startup

[Run]
Filename: "{app}\gui\C2H6O.UI.exe"; Description: "启动 C2H6O 防护中心"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-policy-service.ps1"" -AppDir ""{app}"""; RunOnceId: "C2H6OStopPolicy"; Flags: runhidden waituntilterminated
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-driver.ps1"" -AppDir ""{app}"""; RunOnceId: "C2H6OUnloadDriver"; Flags: runhidden waituntilterminated

[UninstallDelete]
Type: filesandordirs; Name: "{app}\service"
Type: filesandordirs; Name: "{app}\gui"
Type: filesandordirs; Name: "{app}\driver"
Type: filesandordirs; Name: "{app}\scripts"
Type: filesandordirs; Name: "{app}\signatures"
Type: dirifempty; Name: "{app}"

[Code]
function SandboxieInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{pf}\Sandboxie-Plus\Start.exe')) or
            FileExists(ExpandConstant('{pf}\Sandboxie\Start.exe')) or
            FileExists(ExpandConstant('{pf32}\Sandboxie-Plus\Start.exe')) or
            FileExists(ExpandConstant('{pf32}\Sandboxie\Start.exe'));
end;

function InitializeSetup(): Boolean;
var
  Found: Boolean;
begin
  Result := True;
  Found := SandboxieInstalled;
  if not Found then
    MsgBox('未检测到 Sandboxie-Plus。C2H6O 仍会安装，但自动沙箱需要 Sandboxie-Plus 的 Start.exe。' + #13#10 +
           '安装时勾选「安装内置 Sandboxie-Plus」可一并安装。',
           mbInformation, MB_OK);
end;

procedure StopRunningPolicy;
var
  ResultCode: Integer;
  ScriptPath: String;
begin
  { 安装/升级前先停 GUI、旧计划任务和已有 Windows 服务，避免文件被占用。 }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/IM C2H6O.UI.exe /F', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);

  { 旧版本可能仍是计划任务。 }
  ScriptPath := ExpandConstant('{app}\scripts\uninstall-policy-task.ps1');
  if FileExists(ScriptPath) then
    Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
         '-NoProfile -ExecutionPolicy Bypass -File "' + ScriptPath + '" -AppDir "' +
         ExpandConstant('{app}') + '"', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);

  { 新版本是 SCM 服务；升级时先停再删，稍后由 install-policy-service.ps1 重建。 }
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop C2H6OAgent', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Exec(ExpandConstant('{sys}\sc.exe'), 'delete C2H6OAgent', '',
       SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

procedure RunChecked(const FileName, Params, StepName: String);
var
  ResultCode: Integer;
begin
  if not Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException(StepName + ' 无法启动。');
  if ResultCode <> 0 then
    RaiseException(StepName + ' 失败，退出码 ' + IntToStr(ResultCode) +
      '。请查看 C:\C2H6O\data 下的 install-driver.log / install-service.log / service.log。');
end;

var
  DriverDeferred: Boolean;

function RunPowerShellScript(const AppDir, ScriptName, ExtraArgs: String; var ExitCode: Integer): Boolean;
var
  PowerShell, Params: String;
begin
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\' + ScriptName +
            '" -AppDir "' + AppDir + '"';
  if ExtraArgs <> '' then
    Params := Params + ' ' + ExtraArgs;
  Result := Exec(PowerShell, Params, '', SW_HIDE, ewWaitUntilTerminated, ExitCode);
end;

procedure InstallRuntime;
var
  PowerShell, AppDir, SandboxieSetup: String;
  ResultCode: Integer;
  DriverSelected: Boolean;
begin
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  AppDir := ExpandConstant('{app}');
  DriverDeferred := False;

  if IsTaskSelected('sandboxie') and not SandboxieInstalled then
  begin
    ExtractTemporaryFile('Sandboxie-Plus-x64-v1.19.1.exe');
    SandboxieSetup := ExpandConstant('{tmp}\Sandboxie-Plus-x64-v1.19.1.exe');
    if not Exec(SandboxieSetup, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-',
                '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      RaiseException('内置 Sandboxie-Plus 安装器无法启动。');
    if (ResultCode <> 0) and (ResultCode <> 3010) then
      RaiseException('安装内置 Sandboxie-Plus 失败，退出码 ' + IntToStr(ResultCode) + '。');
    if not SandboxieInstalled then
      RaiseException('Sandboxie-Plus 安装完成但没有找到 Start.exe；请检查内置安装器是否被安全软件拦截。');
    if ResultCode = 3010 then
      MsgBox('Sandboxie-Plus 已安装，需要重启后其驱动才会完全生效。', mbInformation, MB_OK);
  end;

  DriverSelected := IsTaskSelected('driver');

  { 驱动模式：0/11=可以直接装；10=刚开启需重启；2=安全启动阻拦；3=其他失败。 }
  if DriverSelected then
  begin
    if not RunPowerShellScript(AppDir, 'protection-mode.ps1', '-Mode driver', ResultCode) then
      RaiseException('无法启动测试签名检测脚本。');

    if ResultCode = 2 then
    begin
      if MsgBox('这台机器启用了安全启动（Secure Boot），Windows 不允许开启测试模式，内核驱动无法加载。'
                + #13#10 + #13#10 +
                '继续安装：只启用用户态防护，沙箱和扫描可用，但无法在内核层拦截 I/O。' + #13#10 +
                '取消安装：先去 BIOS/UEFI 关闭安全启动，再重新运行安装程序。' + #13#10 + #13#10 +
                '要继续安装吗？', mbConfirmation, MB_YESNO) = IDNO then
        RaiseException('已按用户选择取消：使用内核驱动需先关闭安全启动。');
      DriverSelected := False;
    end
    else if ResultCode = 3 then
    begin
      { 驱动是可选件：任何一步失败都不能把整个安装掀翻，否则用户装完是个
        没有服务的空壳（0.3.x 就栽在这里）。降级到纯用户态，继续装。 }
      MsgBox('开启测试签名失败，详见 C:\C2H6O\data\protection-mode.json。' + #13#10#13#10 +
             '继续安装：C2H6O 以用户态运行，扫描、沙箱、回滚都可用，只是没有内核层拦截。',
             mbInformation, MB_OK);
      DriverSelected := False;
    end
    else if ResultCode = 10 then
      DriverDeferred := True;
  end;

  if DriverSelected or IsTaskSelected('installcert') then
    RunChecked(PowerShell,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-cert.ps1" -CerPath "' +
      AppDir + '\driver\C2H6O-test.cer"', '安装测试证书');

  if DriverSelected and (not DriverDeferred) then
  begin
    if not RunPowerShellScript(AppDir, 'install-driver.ps1', '', ResultCode) then
    begin
      MsgBox('驱动安装脚本无法启动，继续以用户态安装。', mbError, MB_OK);
      DriverSelected := False;
    end
    else if ResultCode <> 0 then
    begin
      MsgBox('内核驱动没有装上（退出码 ' + IntToStr(ResultCode) + '）。' + #13#10#13#10 +
             'C2H6O 会以用户态继续运行：扫描、沙箱、回滚都能用，只是没有内核层拦截。' + #13#10 +
             '日志：C:\C2H6O\data\install-driver.log', mbInformation, MB_OK);
      DriverSelected := False;
    end;
  end;

  if DriverSelected and (not DriverDeferred) then
  begin
    { 驱动确实装上了，策略服务必须跟着起来，起不来就是真失败。 }
    RunChecked(PowerShell,
      '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\install-policy-service.ps1" -AppDir "' +
      AppDir + '"', '注册并启动策略服务');
  end
  else
  begin
    { 只装用户态，或驱动要等重启：先建策略服务，驱动缺失时允许服务起不来但要把原因写进日志。 }
    if not RunPowerShellScript(AppDir, 'install-policy-service.ps1', '-AllowStartFailure', ResultCode) then
      RaiseException('策略服务脚本无法启动。');
    if ResultCode <> 0 then
      RaiseException('注册策略服务失败，退出码 ' + IntToStr(ResultCode) + '。');

    if IsTaskSelected('driver') and DriverDeferred then
      RunChecked(PowerShell,
        '-NoProfile -ExecutionPolicy Bypass -File "' + AppDir + '\scripts\schedule-first-boot.ps1" -AppDir "' +
        AppDir + '"', '登记开机安装驱动');
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    StopRunningPolicy;

  if CurStep = ssPostInstall then
  begin
    InstallRuntime;
    if DriverDeferred then
      MsgBox('已开启测试签名，内核驱动与防护将在下次开机时自动安装。' + #13#10 +
             '重启前 C2H6O 运行在用户态模式：能扫描和处置，但不能在内核层拦截 I/O。',
             mbInformation, MB_OK);
    if FileExists('C:\C2H6O\data\reboot-required.txt') then
      MsgBox('驱动文件已暂存，但当前有驱动正在使用，需重启后完成替换。' + #13#10 +
             '重启前旧驱动仍会继续运行，策略服务可以正常使用。',
             mbInformation, MB_OK);
  end;
end;
