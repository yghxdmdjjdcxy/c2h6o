; C2H6O 在线安装器（引导器）
; 本体只有几百 KB：下载 → 校验 SHA-256 → 静默调起离线安装包。
;
; 编译（CI 里由 workflow 传入真实地址、哈希与体积）：
;   ISCC.exe /DMyPayloadUrl="https://.../C2H6O-Setup-0.4.0.exe" ^
;            /DMyPayloadSha256="<sha256>" /DMyPayloadSize=98504176 installer\c2h6o-online.iss
;
; 不传宏时按默认地址编译，用于本地试编译。

#define MyAppName "C2H6O"
#define MyAppVersion "0.4.0"
#define MyAppPublisher "C2H6O Project"
; 与离线包不同的 AppId：在线器本身不注册卸载项，避免和正式产品打架
#define MyAppId "{{7E2A3B2D-6C2F-4D6A-9A5E-3B7C1D9E4F21}"

#ifndef MyPayloadUrl
  #define MyPayloadUrl "https://c2h6o-antivirus.ccwu.cc/dl/C2H6O-Setup-" + MyAppVersion + ".exe"
#endif
#ifndef MyPayloadSha256
  #define MyPayloadSha256 ""
#endif
#ifndef MyPayloadMirror
  #define MyPayloadMirror ""
#endif
#ifndef MyPayloadSize
  #define MyPayloadSize 0
#endif

[Setup]
AppId={#MyAppId}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\C2H6O
DefaultGroupName=C2H6O
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir=..\dist\installer
OutputBaseFilename=C2H6O-Online-{#MyAppVersion}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
WizardImageFile=assets\wizard-banner.png
WizardSmallImageFile=assets\wizard-small.png
SetupIconFile=assets\c2h6o.ico
Uninstallable=no
CreateAppDir=yes
UsePreviousAppDir=yes
SetupLogging=yes
CloseApplications=no
RestartApplications=no

[Languages]
Name: "chinesesimplified"; MessagesFile: "compiler:Languages\ChineseSimplified.isl"

[CustomMessages]
chinesesimplified.OnlineTitle=正在取回 C2H6O 主体
chinesesimplified.OnlineDesc=安装包正在从服务器下载，完成后会自动安装。整个过程不需要你再点下一步。
chinesesimplified.LaunchApp=立即打开 C2H6O 控制台

[Run]
Filename: "{app}\gui\C2H6O.UI.exe"; Description: "{cm:LaunchApp}"; Flags: postinstall nowait skipifsilent; Check: InstallOk

[Code]
var
  DownloadPage: TDownloadWizardPage;
  PayloadPath: String;
  Downloaded: Boolean;
  InstalledOk: Boolean;

function InstallOk: Boolean;
begin
  Result := InstalledOk;
end;

function OnDownloadProgress(const Url, FileName: String; const Progress, ProgressMax: Int64): Boolean;
begin
  Result := True;
end;

procedure InitializeWizard;
begin
  DownloadPage := CreateDownloadPage(
    ExpandConstant('{cm:OnlineTitle}'),
    ExpandConstant('{cm:OnlineDesc}'),
    @OnDownloadProgress);
  PayloadPath := ExpandConstant('{tmp}\C2H6O-Setup.exe');
  Downloaded := False;
  InstalledOk := False;
end;

function TryDownload(const Url: String): Boolean;
begin
  Result := False;
  if Url = '' then exit;

  DownloadPage.Clear;
  DownloadPage.Add(Url, 'C2H6O-Setup.exe', '{#MyPayloadSha256}');
  DownloadPage.Show;
  try
    try
      DownloadPage.Download;
      Result := True;
    except
      Log('download failed: ' + Url + ' · ' + GetExceptionMessage);
    end;
  finally
    DownloadPage.Hide;
  end;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpReady) and (not Downloaded) then
  begin
    if TryDownload('{#MyPayloadUrl}') then
      Downloaded := True
    else if TryDownload('{#MyPayloadMirror}') then
      Downloaded := True;

    if not Downloaded then
    begin
      MsgBox('组件下载失败。' + #13#10#13#10 +
             '可能原因：网络不通、代理拦截，或文件校验不通过。' + #13#10 +
             '可以到官网下载离线安装包，效果完全一样。' + #13#10#13#10 +
             '{#MyPayloadUrl}',
             mbCriticalError, MB_OK);
      Result := False;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Params: String;
  Code: Integer;
begin
  if CurStep = ssPostInstall then
  begin
    Params := '/SILENT /SUPPRESSMSGBOXES /NORESTART /SP- /DIR="' + ExpandConstant('{app}') + '"';
    if not Exec(PayloadPath, Params, '', SW_SHOW, ewWaitUntilTerminated, Code) then
    begin
      MsgBox('无法启动主体安装包：' + SysErrorMessage(Code), mbError, MB_OK);
      exit;
    end;

    if Code <> 0 then
    begin
      MsgBox('主体安装包返回错误码 ' + IntToStr(Code) + '。' + #13#10 +
             '请改用离线安装包重试，安装日志在 ' + ExpandConstant('{tmp}') + '。',
             mbError, MB_OK);
      exit;
    end;

    InstalledOk := True;
  end;
end;
