#define MyAppName "FreeVPN"
#define MyAppVersion "1.3"
#define MyAppPublisher "Wiktor Laskowski"
[Setup]
; Stable installer identity. There was no prior MSI UpgradeCode or installer AppId.
AppId=FreeVPN
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL=https://github.com/itswiktoragain/FreeVPN
AppContact=propalnie15@gmail.com
DefaultDirName={autopf}\FreeVPN
DefaultGroupName=FreeVPN
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\FreeVPN.exe
UninstallDisplayName=FreeVPN
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
OutputDir=..\release
OutputBaseFilename=FreeVPN-1.3-Windows-x64-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupIconFile=freevpn.ico
VersionInfoVersion=1.3.0.0
VersionInfoCompany=Wiktor Laskowski
VersionInfoDescription=FreeVPN Setup
VersionInfoProductName=FreeVPN
VersionInfoProductVersion=1.3
[Files]
Source: "..\dist\FreeVPN.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\FreeVPN-helper\*"; DestDir: "{app}\helper"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
[Icons]
Name: "{group}\FreeVPN"; Filename: "{app}\FreeVPN.exe"
Name: "{autodesktop}\FreeVPN"; Filename: "{app}\FreeVPN.exe"; Tasks: desktopicon
[Tasks]
Name: desktopicon; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked
[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /TN ""FreeVPN Password Watch"" /F"; Flags: runhidden waituntilterminated
[Code]
function GuardIsClear(GuardPath: String): Boolean;
var
  ResultCode: Integer;
begin
  Result := True;
  if FileExists(GuardPath) then begin
    Result := Exec(GuardPath, 'check-clear', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) and (ResultCode = 0);
    if not Result then MsgBox('Disconnect and explicitly unlock FreeVPN before installing or uninstalling it. If needed, use the recovery instructions in the README.', mbError, MB_OK);
  end;
end;
function InitializeSetup(): Boolean;
begin
  Result := GuardIsClear(ExpandConstant('{autopf}\FreeVPN\helper\native_guard.exe'));
end;
function InitializeUninstall(): Boolean;
begin
  Result := GuardIsClear(ExpandConstant('{app}\helper\native_guard.exe'));
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  ResultCode: Integer;
begin
  if CurStep = ssPostInstall then begin
    WizardForm.StatusLabel.Caption := 'Installing the bundled VPN engine and signed TAP network driver...';
    if not Exec(ExpandConstant('{app}\helper\FreeVPN-helper.exe'), 'provision', '', SW_HIDE, ewWaitUntilTerminated, ResultCode) or (ResultCode <> 0) then
      MsgBox('The VPN engine or network driver could not finish installing. Restart Windows if required, then open FreeVPN and connect; it will retry provisioning the bundled engine automatically.', mbInformation, MB_OK);
  end;
end;
