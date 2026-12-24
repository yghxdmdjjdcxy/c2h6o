; C2H6O installer — Inno Setup 7 (ISCC 7.x, x64 edition recommended)
; Build from repo root with:
;   "C:\Program Files\Inno Setup 7\ISCC.exe" installer\c2h6o.iss
;
; Required staging layout (created by the CI workflow or build-installer.bat):
;   installer\stage\service\...   自包含策略服务
;   installer\stage\gui\...       自包含控制台
;   installer\stage\signatures\  特征库（带签名）
;   installer\stage\rules\       YARA 子集
;   installer\stage\rescue\      酒精之剑独立急救 EXE
;
; 0.5.1 起不再分发内核驱动：Windows 只接受微软回签的 .sys，没有 EV 证书就装不上，
; 产品改为纯用户态（检测 / 隔离 / 回滚 / 沙箱）。driver\ 源码保留，将来签得动再接回。

#define MyAppName "C2H6O"
#define MyAppVersion "0.6.5"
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
Name: "chinesesimplified"; MessagesFile: "ChineseSimplified.isl"

[Tasks]
Name: "desktopicon"; Description: "创建桌面快捷方式"; GroupDescription: "附加任务："; Flags: unchecked
Name: "startup"; Description: "登录时自动启动 C2H6O 防护中心"; GroupDescription: "附加任务："
Name: "sandboxie"; Description: "安装内置 Sandboxie-Plus 1.19.1（仅在未检测到时）"; GroupDescription: "依赖组件："

[Files]
Source: "stage\signatures\*"; DestDir: "{app}\signatures"; Flags: ignoreversion
Source: "stage\rules\*"; DestDir: "{app}\rules"; Flags: ignoreversion skipifsourcedoesntexist
Source: "stage\service\*"; DestDir: "{app}\service"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "stage\gui\*"; DestDir: "{app}\gui"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "stage\rescue\C2H6O.AlcoholSword.exe"; DestDir: "{app}\rescue"; DestName: "酒精之剑.exe"; Flags: ignoreversion skipifsourcedoesntexist
; 酒精之剑按用户要求默认落在桌面；Program Files 里保留一份，桌面副本被删也能从开始菜单找回
Source: "stage\rescue\C2H6O.AlcoholSword.exe"; DestDir: "{userdesktop}"; DestName: "酒精之剑.exe"; Flags: ignoreversion skipifsourcedoesntexist
Source: "stage\rescue\C2H6O.AlcoholSword.exe"; DestDir: "{commondesktop}"; DestName: "酒精之剑.exe"; Flags: ignoreversion skipifsourcedoesntexist
Source: "scripts\*.ps1"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "scripts\*.cmd"; DestDir: "{app}\scripts"; Flags: ignoreversion
Source: "vendor\Sandboxie-Plus-x64-v1.19.1.exe"; DestDir: "{tmp}"; Flags: dontcopy
Source: "vendor\GPL-3.0.txt"; DestDir: "{app}\licenses"; Flags: ignoreversion
Source: "THIRD-PARTY-NOTICES.txt"; DestDir: "{app}"; Flags: ignoreversion
Source: "README-build.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"
Name: "{group}\酒精之剑（急救）"; Filename: "{app}\rescue\酒精之剑.exe"; WorkingDir: "{app}\rescue"
Name: "{group}\卸载 C2H6O"; Filename: "{uninstallexe}"
Name: "{autodesktop}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"; Tasks: desktopicon
Name: "{userstartup}\C2H6O 防护中心"; Filename: "{app}\gui\C2H6O.UI.exe"; WorkingDir: "{app}\gui"; Tasks: startup

[Run]
Filename: "{app}\gui\C2H6O.UI.exe"; Description: "启动 C2H6O 防护中心"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sysnative}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-policy-service.ps1"" -AppDir ""{app}"""; RunOnceId: "C2H6OStopPolicy"; Flags: runhidden waituntilterminated
Filename: "{sysnative}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall-driver.ps1"" -AppDir ""{app}"""; RunOnceId: "C2H6OUnloadDriver"; Flags: runhidden waituntilterminated

[UninstallDelete]
Type: files; Name: "{userdesktop}\酒精之剑.exe"
Type: files; Name: "{commondesktop}\酒精之剑.exe"
Type: filesandordirs; Name: "{app}\rescue"
Type: filesandordirs; Name: "{app}\service"
Type: filesandordirs; Name: "{app}\gui"
Type: filesandordirs; Name: "{app}\driver"
Type: filesandordirs; Name: "{app}\scripts"
Type: filesandordirs; Name: "{app}\signatures"
Type: dirifempty; Name: "{app}"

[Code]
function RescueExists: Boolean;
begin
  Result := FileExists(ExpandConstant('{src}\stage\rescue\C2H6O.AlcoholSword.exe'));
end;

function SandboxieInstalled: Boolean;
begin
  Result := FileExists(ExpandConstant('{pf}\Sandboxie-Plus\Start.exe')) or
            FileExists(ExpandConstant('{pf}\Sandboxie\Start.exe')) or
            FileExists(ExpandConstant('{pf32}\Sandboxie-Plus\Start.exe')) or
            FileExists(ExpandConstant('{pf32}\Sandboxie\Start.exe'));
end;

{ ---- 安装包自校验：跑起来先对服务器上的 SHA，对不上就停 ----
  拿到的是被改过的包（镜像缓存、二次打包、U 盘里被替换），再往下装就是把
  别人的代码装进 Program Files。校验清单是纯文本，一行一个文件：
  C2H6O-Setup-0.6.0.exe <sha256> }

const
  VerifyUrl = 'https://c2h6o-antivirus.ccwu.cc/verify.txt';

{ 浏览器重复下载会存成「xxx (1).exe」，去掉这个后缀再查清单，
  否则改过的副本改个名就能绕过校验。 }
function NormalizeName(const N: String): String;
var
  Dot, P, I: Integer;
  Base, Ext: String;
  Digits: Boolean;
begin
  Dot := Length(N);
  while (Dot > 0) and (N[Dot] <> '.') do Dec(Dot);
  if Dot = 0 then
  begin
    Result := N;
    Exit;
  end;
  Base := Copy(N, 1, Dot - 1);
  Ext := Copy(N, Dot, Length(N));
  if (Length(Base) > 3) and (Base[Length(Base)] = ')') then
  begin
    P := Length(Base);
    while (P > 0) and (Base[P] <> '(') do Dec(P);
    if (P > 1) and (Base[P - 1] = ' ') then
    begin
      Digits := True;
      for I := P + 1 to Length(Base) - 1 do
        if (Base[I] < '0') or (Base[I] > '9') then Digits := False;
      if Digits then Base := Copy(Base, 1, P - 2);
    end;
  end;
  Result := Base + Ext;
end;

{ 用 PowerShell 抓校验清单：8 秒超时，失败立刻返回，不拖住安装器。 }
function FetchVerifyList(const Dest: String): Boolean;
var
  Script, ScriptPath, PsExe: String;
  Code: Integer;
begin
  Result := False;
  ScriptPath := ExpandConstant('{tmp}\c2h6o-verify.ps1');
  PsExe := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe');
  if not FileExists(PsExe) then Exit;

  Script :=
    'param([string]$Url,[string]$Out)' + #13#10 +
    'try {' + #13#10 +
    '  $r=[Net.HttpWebRequest]::Create($Url)' + #13#10 +
    '  $r.Timeout=8000; $r.ReadWriteTimeout=8000; $r.UserAgent="C2H6O-Setup"' + #13#10 +
    '  $p=$r.GetResponse(); $s=$p.GetResponseStream()' + #13#10 +
    '  $t=(New-Object IO.StreamReader($s)).ReadToEnd(); $p.Close()' + #13#10 +
    '  [IO.File]::WriteAllText($Out,$t,[Text.Encoding]::ASCII)' + #13#10 +
    '  exit 0' + #13#10 +
    '} catch { exit 1 }';
  if not SaveStringToFile(ScriptPath, Script, False) then Exit;

  if not Exec(PsExe, '-NoProfile -ExecutionPolicy Bypass -File "' + ScriptPath +
              '" -Url "' + VerifyUrl + '" -Out "' + Dest + '"', '',
              SW_HIDE, ewWaitUntilTerminated, Code) then Exit;
  Result := (Code = 0) and FileExists(Dest);
end;

function VerifyOwnIntegrity: Boolean;
var
  Lines: TArrayOfString;
  i, p: Integer;
  Line, Name, Want, Got, Temp: String;
begin
  Result := True;
  Temp := ExpandConstant('{tmp}\c2h6o-verify.txt');
  { 不用 DownloadTemporaryFile：它走 WinInet，连不上时没有超时，会把安装器
    永远卡在加载窗口。改成调 PowerShell 带超时抓清单，失败就走离线分支。 }
  if not FetchVerifyList(Temp) then
  begin
    { 无人值守安装不能弹自定义确认框，否则在没有桌面的环境里会一直等待。
      与交互模式的默认答案一致：允许离线安装，后续仍由安装后校验兜底。 }
    if WizardSilent then
    begin
      Result := True;
      Exit;
    end;
    { 离线装机场景：拿不到清单不硬拦，但要让人知道这次没校验 }
    Result := MsgBox('连不上校验服务器，这次没法确认安装包完不完整。' + #13#10#13#10 +
                     '仍要继续安装吗？', mbConfirmation, MB_YESNO) = IDYES;
    Exit;
  end;

  if not LoadStringsFromFile(Temp, Lines) then Exit;

  Name := NormalizeName(ExtractFileName(ExpandConstant('{srcexe}')));
  Want := '';
  for i := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[i]);
    p := Pos(' ', Line);
    if p <= 0 then Continue;
    if CompareText(Copy(Line, 1, p - 1), Name) = 0 then
    begin
      Want := Lowercase(Trim(Copy(Line, p + 1, Length(Line))));
      Break;
    end;
  end;

  { 清单里没有这个名字：开发构建，放行 }
  if Want = '' then Exit;

  Got := Lowercase(GetSHA256OfFile(ExpandConstant('{srcexe}')));
  if Got = Want then Exit;

  if not WizardSilent then
    MsgBox('安装包校验失败，文件可能被改过或没下载完整。' + #13#10#13#10 +
         '文件名：' + Name + #13#10 +
         '期望 SHA-256：' + Want + #13#10 +
         '实际 SHA-256：' + Got + #13#10#13#10 +
         '请回到官网重新下载：https://c2h6o-antivirus.ccwu.cc/download.html',
         mbError, MB_OK);
  Result := False;
end;

function InitializeSetup(): Boolean;
var
  Found: Boolean;
begin
  if not VerifyOwnIntegrity then
  begin
    Result := False;
    Exit;
  end;
  Result := True;
  Found := SandboxieInstalled;
  if not Found and not WizardSilent then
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
    Exec(ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe'),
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
  PowerShell := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe');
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
  PowerShell := ExpandConstant('{sysnative}\WindowsPowerShell\v1.0\powershell.exe');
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
    if (ResultCode = 3010) and (not WizardSilent) then
      MsgBox('Sandboxie-Plus 已安装，需要重启后才会完全生效。', mbInformation, MB_OK);
  end;

  { 0.5.1 起只做用户态：不装内核驱动、不碰测试签名，装完即可用。
    策略服务就是产品的全部，起不来必须让用户看见，而不是装完一个空壳。 }
  if not RunPowerShellScript(AppDir, 'install-policy-service.ps1', '', ResultCode) then
    RaiseException('策略服务脚本无法启动。');
  if (ResultCode <> 0) and (not WizardSilent) then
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



