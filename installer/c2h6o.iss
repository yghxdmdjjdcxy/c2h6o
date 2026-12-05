; C2H6O installer — Inno Setup 7 (ISCC 7.x, x64 edition recommended)
; Build from repo root with:
;   "C:\Program Files\Inno Setup 7\ISCC.exe" installer\c2h6o.iss
;
; Required staging layout (created by the CI workflow or build-installer.bat):
;   installer\stage\service\...   自包含策略服务
;   installer\stage\gui\...       自包含控制台
;   installer\stage\signatures\  特征库（带签名）
;   installer\stage\rules\       YARA 子集
;
; 0.5.1 起不再分发内核驱动：Windows 只接受微软回签的 .sys，没有 EV 证书就装不上，
; 产品改为纯用户态（检测 / 隔离 / 回滚 / 沙箱）。driver\ 源码保留，将来签得动再接回。

#define MyAppName "C2H6O"
#define MyAppVersion "0.5.3"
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

[Files]
Source: "stage\signatures\*"; DestDir: "{app}\signatures"; Flags: ignoreversion
Source: "stage\rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion skipifsourcedoesntexist
Source: "stage\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "stage\gui\*"; DestDir: "{app}\gui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "scripts\*.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "scripts\*.cmd"; DestDir: "{app}\scripts"; Flags: ignoreversion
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
      '。请查看 C:\C2H6O\data 下的 install-service.log / service.log。');
end;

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
begin
  PowerShell := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
  AppDir := ExpandConstant('{app}');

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
      MsgBox('Sandboxie-Plus 已安装，需要重启后才会完全生效。', mbInformation, MB_OK);
  end;

  { 0.5.1 起只做用户态：不装内核驱动、不碰测试签名，装完即可用。
    策略服务就是产品的全部，起不来必须让用户看见，而不是装完一个空壳。 }
  if not RunPowerShellScript(AppDir, 'install-policy-service.ps1', '', ResultCode) then
    RaiseException('策略服务脚本无法启动。');
  if ResultCode <> 0 then
    MsgBox('策略服务没能起来（退出码 ' + IntToStr(ResultCode) + '）。' + #13#10#13#10 +
           '文件已经装好，但实时防护不可用。日志：C:\C2H6O\data\install-service.log' + #13#10 +
           '可以重新运行安装程序，或手动执行 scripts\install-policy-service.ps1。',
           mbError, MB_OK);
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssInstall then
    StopRunningPolicy;

  if CurStep = ssPostInstall then
    InstallRuntime;
end;
