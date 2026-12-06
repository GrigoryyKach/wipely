; Garnet Compass: the neighbour. Same vendor as the other test apps. It must survive when any of them is removed.

#ifndef AppExe
  #define AppExe "..\..\out\WipelyTestApp.exe"
#endif

[Setup]
AppId={{9E1F7A33-2C4B-4D58-8A06-4B7C1D2E9F55}
AppName=Garnet Compass
AppVersion=2.3.1
AppPublisher=WipelyTestlab Ltd
DefaultDirName={autopf}\WipelyTestlab\GarnetCompass
DefaultGroupName=Garnet Compass
PrivilegesRequired=admin
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\..\out
OutputBaseFilename=GarnetCompass-setup
Compression=lzma2
SolidCompression=yes
DisableProgramGroupPage=yes
DisableWelcomePage=yes
UninstallDisplayIcon={app}\GarnetCompass.exe

[Files]
Source: "{#AppExe}"; DestDir: "{app}"; DestName: "GarnetCompass.exe"; Flags: ignoreversion

[Icons]
Name: "{group}\Garnet Compass"; Filename: "{app}\GarnetCompass.exe"

[Registry]
Root: HKCU; Subkey: "Software\WipelyTestlab\GarnetCompass"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\WipelyTestlab\GarnetCompass"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletekey

[Run]
Filename: "{app}\GarnetCompass.exe"; Parameters: "--first-run WipelyTestlab GarnetCompass"; Flags: runasoriginaluser waituntilterminated
