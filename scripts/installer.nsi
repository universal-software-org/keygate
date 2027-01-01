; Keygate Windows installer & updater (NSIS 3)
; Builds keygate-setup.exe:
;   makensis -DVERSION=0.1.0 -DWIN_FILE_VERSION=0.1.0.0 -DSRCDIR=dist -DOUTFILE=dist/keygate-setup.exe scripts/installer.nsi

Unicode True
SetCompressor /SOLID lzma

!ifndef VERSION
  !define VERSION "0.1.0"
!endif
!ifndef WIN_FILE_VERSION
  !define WIN_FILE_VERSION "0.1.0.0"
!endif
!ifndef SRCDIR
  !define SRCDIR "..\dist"
!endif
!ifndef OUTFILE
  !define OUTFILE "..\dist\keygate-setup.exe"
!endif

!include "MUI2.nsh"
!include "x64.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"

Name "Keygate ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\keygate"
RequestExecutionLevel admin

VIProductVersion "${WIN_FILE_VERSION}"
VIAddVersionKey "ProductName" "Keygate"
VIAddVersionKey "CompanyName" "Universal Software"
VIAddVersionKey "FileDescription" "Keygate Installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"

!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Keygate"
!define MUI_ICON "..\crates\keygate-win\icon\keygate.ico"
!define MUI_UNICON "..\crates\keygate-win\icon\keygate.ico"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_NOAUTOCLOSE
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Start Keygate now"
!define MUI_FINISHPAGE_RUN_FUNCTION "LaunchKeygate"

Var IsUpdate

!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipOnUpdate
!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipOnUpdate
!insertmacro MUI_PAGE_LICENSE "..\LICENSE"
!insertmacro MUI_PAGE_INSTFILES
!define MUI_PAGE_CUSTOMFUNCTION_PRE SkipOnUpdate
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Function .onInit
  StrCpy $IsUpdate "0"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/UPDATE" $R1
  ${IfNot} ${Errors}
    StrCpy $IsUpdate "1"
    SetAutoClose true
  ${EndIf}
FunctionEnd

Function SkipOnUpdate
  ${If} $IsUpdate == "1"
    Abort
  ${EndIf}
FunctionEnd

; Launch through Explorer so keygate-agent.exe runs as the logged-in user, NOT elevated.
Function LaunchKeygate
  SetShellVarContext all
  Exec '"$WINDIR\explorer.exe" "$SMPROGRAMS\Keygate.lnk"'
FunctionEnd

Function .onInstSuccess
  ${If} $IsUpdate == "1"
    Call LaunchKeygate
  ${EndIf}
FunctionEnd

; Stop a running process cleanly using system taskkill, wait up to 5s (locale-independent), then force-kill if stuck.
; Defined as Functions (not inlined Section macros) so the retry loop never causes NSIS's instruction-counted
; progress bar to jump backward or skew most of the bar before files are extracted.
!macro DefineStopProcess UN
  Function ${UN}StopProcess
    Exch $0 ; process image name
    Push $R2
    Push $R3

    nsExec::Exec '"$SYSDIR\cmd.exe" /S /C ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq $0" /NH | "$SYSDIR\find.exe" /I "$0""'
    Pop $R3
    ${If} $R3 != 0
      Goto done
    ${EndIf}

    DetailPrint "Stopping $0..."
    nsExec::Exec '"$SYSDIR\taskkill.exe" /IM $0'
    Pop $R3
    StrCpy $R2 0
    ${DoWhile} $R2 < 10
      nsExec::Exec '"$SYSDIR\cmd.exe" /S /C ""$SYSDIR\tasklist.exe" /FI "IMAGENAME eq $0" /NH | "$SYSDIR\find.exe" /I "$0""'
      Pop $R3
      ${If} $R3 != 0
        Goto done
      ${EndIf}
      Sleep 500
      IntOp $R2 $R2 + 1
    ${Loop}
    nsExec::Exec '"$SYSDIR\taskkill.exe" /F /IM $0'
    Pop $R3
    Sleep 250

    done:
    Pop $R3
    Pop $R2
    Pop $0
  FunctionEnd
!macroend

!insertmacro DefineStopProcess ""
!insertmacro DefineStopProcess "un."

Section "Install"
  SetRegView 64
  SetOutPath "$INSTDIR"

  ; Stop any running agent, bridge, UI, or CLI cleanly before replacing binaries.
  Push "keygate-agent.exe"
  Call StopProcess
  Push "keygate-bridge.exe"
  Call StopProcess
  Push "keygate-ui.exe"
  Call StopProcess
  Push "keygate.exe"
  Call StopProcess

  ClearErrors
  File "${SRCDIR}\keygate.exe"
  File "${SRCDIR}\keygate-agent.exe"
  File "${SRCDIR}\keygate-bridge.exe"
  File "${SRCDIR}\keygate-ui.exe"
  File "..\LICENSE"
  File "..\THIRD-PARTY-NOTICES.txt"
  ${If} ${Errors}
    SetErrorLevel 1
    Abort "Failed to copy Keygate binaries (a running process may still hold a file lock)."
  ${EndIf}

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Remove legacy per-user shortcuts if present, then install all-users shortcuts.
  SetShellVarContext current
  Delete "$SMPROGRAMS\Keygate.lnk"
  Delete "$SMSTARTUP\Keygate.lnk"

  SetShellVarContext all
  CreateShortcut "$SMPROGRAMS\Keygate.lnk" "$INSTDIR\keygate-agent.exe" "run --pipe openssh-ssh-agent" "$INSTDIR\keygate-agent.exe" 0
  CreateShortcut "$SMSTARTUP\Keygate.lnk" "$INSTDIR\keygate-agent.exe" "run --pipe openssh-ssh-agent --tray" "$INSTDIR\keygate-agent.exe" 0

  ; Allow inbound TCP 7390 to keygate-bridge.exe on Private networks only (Public/Domain stay blocked).
  nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Keygate Phone Bridge"'
  Pop $R4
  nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall add rule name="Keygate Phone Bridge" dir=in action=allow program="$INSTDIR\keygate-bridge.exe" protocol=TCP localport=7390 profile=private edge=no remoteip=LocalSubnet,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10'
  Pop $R4
  ${If} $R4 != 0
    DetailPrint "Note: could not configure Windows Firewall rule for keygate-bridge.exe (exit $R4)."
  ${EndIf}

  ; Register in Windows Installed Apps / Add or Remove Programs.
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayName" "Keygate"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINST_KEY}" "Publisher" "Universal Software"
  WriteRegStr HKLM "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\keygate-agent.exe"
  WriteRegStr HKLM "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINST_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKLM "${UNINST_KEY}" "URLInfoAbout" "https://github.com/universal-software-org/keygate"
  WriteRegStr HKLM "${UNINST_KEY}" "URLUpdateInfo" "https://github.com/universal-software-org/keygate/releases"
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINST_KEY}" "NoRepair" 1
SectionEnd

Section "Uninstall"
  SetRegView 64

  Push "keygate-agent.exe"
  Call un.StopProcess
  Push "keygate-bridge.exe"
  Call un.StopProcess
  Push "keygate-ui.exe"
  Call un.StopProcess
  Push "keygate.exe"
  Call un.StopProcess

  nsExec::Exec '"$SYSDIR\netsh.exe" advfirewall firewall delete rule name="Keygate Phone Bridge"'
  Pop $R4

  SetShellVarContext current
  Delete "$SMPROGRAMS\Keygate.lnk"
  Delete "$SMSTARTUP\Keygate.lnk"

  SetShellVarContext all
  Delete "$SMPROGRAMS\Keygate.lnk"
  Delete "$SMSTARTUP\Keygate.lnk"

  Delete "$INSTDIR\keygate.exe"
  Delete "$INSTDIR\keygate-agent.exe"
  Delete "$INSTDIR\keygate-bridge.exe"
  Delete "$INSTDIR\keygate-ui.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD-PARTY-NOTICES.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"

  DeleteRegKey HKLM "${UNINST_KEY}"
  ; Keys, vault, and history in %LOCALAPPDATA%\keygate are intentionally preserved.
SectionEnd
