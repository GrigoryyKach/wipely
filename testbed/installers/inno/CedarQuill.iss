; Cedar Quill: an Inno Setup test app. The uninstaller removes only the files; everything else is left on purpose.
; Leaves: HKCU\Software\WipelyTestlab\CedarQuill, a Run value, the scheduled task \WipelyTestlab\CedarQuill Updater,
; %APPDATA%\WipelyTestlab\CedarQuill written on first run.

#ifndef AppExe
  #define AppExe "..\..\out\WipelyTestApp.exe"
#endif

[Setup]
AppId={{C3D4A1B2-7E5F-4A60-9B1C-5E2D8F3A6B77}
AppName=Cedar Quill
AppVersion=1.0.0
AppPublisher=WipelyTestlab Ltd
DefaultDirName={autopf}\WipelyTestlab\CedarQuill
DefaultGroupName=Cedar Quill
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\..\out
OutputBaseFilename=CedarQuill-setup
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
DisableWelcomePage=yes
UninstallDisplayIcon={app}\CedarQuill.exe

[Files]
Source: "{#AppExe}"; DestDir: "{app}"; DestName: "CedarQuill.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\Cedar Quill"; Filename: "{app}\CedarQuill.exe"
Name: "{autodesktop}\Cedar Quill"; Filename: "{app}\CedarQuill.exe"

[Registry]
; No uninsdeletekey / uninsdeletevalue: these stay behind.
Root: HKCU; Subkey: "Software\WipelyTestlab\CedarQuill"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"
Root: HKCU; Subkey: "Software\WipelyTestlab\CedarQuill"; ValueType: dword; ValueName: "Telemetry"; ValueData: 0
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "CedarQuill"; ValueData: """{app}\CedarQuill.exe"" --tray"

[Run]
Filename: "{app}\CedarQuill.exe"; Parameters: "--first-run WipelyTestlab CedarQuill"; Flags: runasoriginaluser waituntilterminated
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /F /TN ""\WipelyTestlab\CedarQuill Updater"" /SC DAILY /ST 03:00 /TR ""\""{app}\CedarQuill.exe\"" --task"""; Flags: runhidden waituntilterminated
