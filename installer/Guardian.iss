#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

#define RepoRoot GetEnv("GUARDIAN_REPO_ROOT")
#define PayloadRoot GetEnv("GUARDIAN_SETUP_PAYLOAD")
#define OutputRoot GetEnv("GUARDIAN_SETUP_OUTPUT")

[Setup]
AppId={{70EA1D0D-397E-4D6D-A1F4-F08B853074CC}
AppName=Guardian
AppVersion={#AppVersion}
AppPublisher=Guardian
DefaultDirName={autopf}\Guardian
DefaultGroupName=Guardian
DisableProgramGroupPage=yes
OutputDir={#OutputRoot}
OutputBaseFilename=Guardian-Setup-{#AppVersion}
SetupIconFile={#RepoRoot}\src\Guardian.Desktop\Assets\guardian.ico
UninstallDisplayIcon={app}\Desktop\Guardian.Desktop.exe
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=admin
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
CloseApplications=yes
RestartApplications=no
Uninstallable=yes
SetupLogging=yes
VersionInfoCompany=Guardian
VersionInfoProductName=Guardian
VersionInfoProductVersion={#AppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Dirs]
Name: "{commonappdata}\Guardian"

[Files]
Source: "{#PayloadRoot}\Desktop\*"; DestDir: "{app}\Desktop"; Excludes: "*.pdb,*.xml,*.lib"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\Service\*"; DestDir: "{app}\Service"; Excludes: "*.pdb,*.xml,*.lib,appsettings.Development.json"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#PayloadRoot}\Models\*"; DestDir: "{commonappdata}\Guardian\models"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#RepoRoot}\scripts\windows-service\Install-GuardianService.ps1"; DestDir: "{app}\scripts\windows-service"; Flags: ignoreversion
Source: "{#RepoRoot}\scripts\windows-service\Uninstall-GuardianService.ps1"; DestDir: "{app}\scripts\windows-service"; Flags: ignoreversion
Source: "{#RepoRoot}\scripts\windows-service\Get-GuardianServiceStatus.ps1"; DestDir: "{app}\scripts\windows-service"; Flags: ignoreversion
Source: "{#RepoRoot}\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Guardian"; Filename: "{app}\Desktop\Guardian.Desktop.exe"; WorkingDir: "{app}\Desktop"
Name: "{autodesktop}\Guardian"; Filename: "{app}\Desktop\Guardian.Desktop.exe"; WorkingDir: "{app}\Desktop"; Tasks: desktopicon

[Run]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\windows-service\Install-GuardianService.ps1"" -BinaryPath ""{app}\Service\Guardian.Service.exe"" -StartService"; StatusMsg: "Installing and starting the Guardian service..."; Flags: runhidden waituntilterminated
Filename: "{app}\Desktop\Guardian.Desktop.exe"; Description: "Launch Guardian"; Flags: postinstall nowait skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\windows-service\Uninstall-GuardianService.ps1"" -Confirm:$false"; RunOnceId: "GuardianService"; Flags: runhidden waituntilterminated

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ScriptPath: String;
  Params: String;
  ResultCode: Integer;
begin
  Result := '';
  ScriptPath := ExpandConstant('{app}\scripts\windows-service\Uninstall-GuardianService.ps1');
  if FileExists(ScriptPath) then
  begin
    Params := '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' + ScriptPath + '" -Confirm:$false';
    if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
      Params, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      Result := 'Guardian could not stop its existing Windows service for the upgrade.'
    else if ResultCode <> 0 then
      Result := 'Guardian could not stop its existing Windows service for the upgrade (exit code ' +
        IntToStr(ResultCode) + ').';
  end;
end;
