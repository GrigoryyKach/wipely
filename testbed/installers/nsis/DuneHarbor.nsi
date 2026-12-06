; Dune Harbor: an NSIS test app. Its uninstaller removes only the folder, the shortcut and the uninstall entry.
; Left behind on purpose: the service DuneHarborSvc, the task \WipelyTestlab\DuneHarbor Sync, a firewall rule,
; the shell verb, the App Paths entry, %APPDATA% and %LOCALAPPDATA% data.

Unicode true
RequestExecutionLevel admin
!include "x64.nsh"

!ifndef APPEXE
  !define APPEXE "..\..\out\WipelyTestApp.exe"
!endif

Name "Dune Harbor"
OutFile "..\..\out\DuneHarbor-setup.exe"
InstallDir "$PROGRAMFILES64\WipelyTestlab\DuneHarbor"
ShowInstDetails nevershow
ShowUninstDetails nevershow

!define UNKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DuneHarbor"

Page instfiles
UninstPage instfiles

Section "Install"
  SetRegView 64
  SetOutPath "$INSTDIR"
  File "/oname=DuneHarbor.exe" "${APPEXE}"
  WriteUninstaller "$INSTDIR\uninstall.exe"

  ; Uninstall entry
  WriteRegStr HKLM "${UNKEY}" "DisplayName" "Dune Harbor"
  WriteRegStr HKLM "${UNKEY}" "DisplayVersion" "3.1.0"
  WriteRegStr HKLM "${UNKEY}" "Publisher" "WipelyTestlab Ltd"
  WriteRegStr HKLM "${UNKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNKEY}" "DisplayIcon" "$INSTDIR\DuneHarbor.exe,0"
  WriteRegStr HKLM "${UNKEY}" "UninstallString" '"$INSTDIR\uninstall.exe"'
  WriteRegStr HKLM "${UNKEY}" "QuietUninstallString" '"$INSTDIR\uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNKEY}" "NoRepair" 1

  ; Shortcut
  CreateDirectory "$SMPROGRAMS\Dune Harbor"
  CreateShortcut "$SMPROGRAMS\Dune Harbor\Dune Harbor.lnk" "$INSTDIR\DuneHarbor.exe"

  ; App Paths, shell verb
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\App Paths\DuneHarbor.exe" "" "$INSTDIR\DuneHarbor.exe"
  WriteRegStr HKLM "Software\Classes\*\shell\DuneHarborOpen" "" "Open with Dune Harbor"
  WriteRegStr HKLM "Software\Classes\*\shell\DuneHarborOpen\command" "" '"$INSTDIR\DuneHarbor.exe" "%1"'

  ; Service (not started), task, firewall rule
  nsExec::Exec 'sc.exe create DuneHarborSvc binPath= "\"$INSTDIR\DuneHarbor.exe\" --service DuneHarborSvc" start= demand DisplayName= "Dune Harbor Sync Service"'
  nsExec::Exec 'schtasks.exe /Create /F /TN "\WipelyTestlab\DuneHarbor Sync" /SC DAILY /ST 04:00 /TR "\"$INSTDIR\DuneHarbor.exe\" --task"'
  nsExec::Exec 'netsh.exe advfirewall firewall add rule name="Dune Harbor" dir=in action=allow program="$INSTDIR\DuneHarbor.exe" enable=yes'

  ; User data: AppData and LocalAppData of the user who runs the installer
  SetShellVarContext current
  CreateDirectory "$APPDATA\WipelyTestlab\DuneHarbor"
  FileOpen $0 "$APPDATA\WipelyTestlab\DuneHarbor\settings.ini" w
  FileWrite $0 "[DuneHarbor]$\r$\nfirst_run=1$\r$\n"
  FileClose $0
  CreateDirectory "$LOCALAPPDATA\WipelyTestlab\DuneHarbor\cache"
  FileOpen $0 "$LOCALAPPDATA\WipelyTestlab\DuneHarbor\cache\tiles.bin" w
  FileWrite $0 "cache"
  FileClose $0
SectionEnd

Section "Uninstall"
  SetRegView 64
  Delete "$INSTDIR\DuneHarbor.exe"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
  Delete "$SMPROGRAMS\Dune Harbor\Dune Harbor.lnk"
  RMDir "$SMPROGRAMS\Dune Harbor"
  DeleteRegKey HKLM "${UNKEY}"
SectionEnd
