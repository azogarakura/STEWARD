; STEWARD per-user Windows installer.
; Inno Setup is an operator-installed build tool and is not a runtime dependency.
; Installation and uninstallation never seed, write, or delete %APPDATA%\STEWARD.

#define MyAppName "STEWARD"
#define MyAppVersion "1.0.0"
#define MyAppPublisher "STEWARD"
#define MyAppExeName "STEWARD.exe"

[Setup]
AppId={{9B7A6F16-6BB9-4C36-A7F1-6E24B58BD9A4}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\dist\installer
OutputBaseFilename=STEWARD-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
DisableProgramGroupPage=yes
; No install-time network, telemetry, or auto-update behavior.
CloseApplications=yes
RestartApplications=no

[Files]
Source: "..\dist\STEWARD\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName}"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Only application files under {app} are removed. User data under
; %APPDATA%\STEWARD is intentionally preserved on uninstall.
Type: filesandordirs; Name: "{app}"
