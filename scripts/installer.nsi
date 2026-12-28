; Keygate Windows installer & updater (NSIS 3)
; Builds keygate-setup.exe:
;   makensis -DVERSION=0.1.0 -DSRCDIR=dist -DOUTFILE=dist/keygate-setup.exe scripts/installer.nsi

Unicode True
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef SRCDIR
  !define SRCDIR "..\dist"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\dist\keygate-setup.exe"
!endif

!include "MUI2.nsh"
!include "x64.nsh"

Name "Keygate ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\keygate"
InstallDirRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\Keygate" "InstallLocation"
RequestExecutionLevel admin

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Keygate"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start Keygate now"
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchKeygate"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

; Launch through Explorer so keygate-agent.exe runs as the logged-in user, NOT elevated.
Function LaunchKeygate
  Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\Keygate.lnk"'
FunctionEnd

Section "Install"
  SetRegView 64
  SetOutPath "$INSTDIR"

  ; Stop any running agent cleanly before replacing binaries.
  nsExec::Exec 'taskkill /IM keygate-agent.exe'
  Sleep 1500
  nsExec::Exec 'taskkill /IM keygate-bridge.exe'
  Sleep 500

  File "${SRCDIR}\keygate.exe"
  File "${SRCDIR}\keygate-agent.exe"
  File "${SRCDIR}\keygate-bridge.exe"
  File "..\LICENSE"
  File "..\THIRD-PARTY-NOTICES.txt"

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Start Menu and Startup shortcuts (current user).
  CreateShortcut "$SMPROGRAMS\Keygate.lnk" "$INSTDIR\keygate-agent.exe" "run --pipe openssh-ssh-agent" "$INSTDIR\keygate-agent.exe" 0
  CreateShortcut "$SMSTARTUP\Keygate.lnk" "$INSTDIR\keygate-agent.exe" "run --pipe openssh-ssh-agent" "$INSTDIR\keygate-agent.exe" 0

  ; Register in Windows Installed Apps / Add or Remove Programs.
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "Keygate"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "Keygate"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\keygate-agent.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64

  nsExec::Exec 'taskkill /IM keygate-agent.exe'
  Sleep 1500
  nsExec::Exec 'taskkill /IM keygate-bridge.exe'
  Sleep 500

  Delete "$SMPROGRAMS\Keygate.lnk"
  Delete "$SMSTARTUP\Keygate.lnk"

  Delete "$INSTDIR\keygate.exe"
  Delete "$INSTDIR\keygate-agent.exe"
  Delete "$INSTDIR\keygate-bridge.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  ; Keys, vault, and history in %LOCALAPPDATA%\keygate are intentionally preserved.
SectionEnd
