; Carbon standard Windows installer (NSIS 3)
; Bundles only carbon.exe, carbon-svc.exe, license files, and native Uninstall.exe.
; Zero PowerShell scripts are shipped inside the installed package.

Unicode true
RequestExecutionLevel admin
SetCompressor /SOLID lzma

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "x64.nsh"

!ifndef CARBON_VERSION
  !define CARBON_VERSION "0.1.0"
!endif
!ifndef CARBON_STAGE_DIR
  !define CARBON_STAGE_DIR "..\dist\nsis-stage"
!endif
!ifndef CARBON_OUT_FILE
  !define CARBON_OUT_FILE "..\dist\Carbon-Setup-${CARBON_VERSION}-x64.exe"
!endif
!ifndef CARBON_ICON
  !define CARBON_ICON "..\crates\ui-tauri\icons\icon.ico"
!endif

!define APP_NAME "Carbon"
!define APP_PUBLISHER "Carbon"
!define APP_URL "https://github.com/fraa2a/Carbon"
!define SERVICE_NAME "Carbon"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\Carbon"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"

Name "${APP_NAME} ${CARBON_VERSION}"
OutFile "${CARBON_OUT_FILE}"
InstallDir "$PROGRAMFILES64\Carbon"
InstallDirRegKey HKLM "${UNINSTALL_KEY}" "InstallLocation"
BrandingText "${APP_NAME} Protection"

VIProductVersion "${CARBON_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "CompanyName" "${APP_PUBLISHER}"
VIAddVersionKey "FileDescription" "${APP_NAME} Installer"
VIAddVersionKey "FileVersion" "${CARBON_VERSION}"
VIAddVersionKey "ProductVersion" "${CARBON_VERSION}"
VIAddVersionKey "LegalCopyright" "GPL-3.0-or-later"

!define MUI_ICON "${CARBON_ICON}"
!define MUI_UNICON "${CARBON_ICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_RUN "$INSTDIR\carbon.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open Carbon"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "${CARBON_STAGE_DIR}\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Var ServiceExisted
Var ProgramDataDir

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP|MB_OK "Carbon requires 64-bit Windows."
    Abort
  ${EndIf}
  SetRegView 64
  StrCpy $InstDir "$PROGRAMFILES64\Carbon"
FunctionEnd

Function un.onInit
  SetRegView 64
FunctionEnd

Section "Carbon" SEC_MAIN
  SectionIn RO

  ; Close running desktop app so carbon.exe can be replaced cleanly.
  DetailPrint "Closing Carbon desktop app if running..."
  nsExec::ExecToLog 'taskkill /IM carbon.exe /F'

  ; Check whether the Windows service already exists and stop it before replacing binaries.
  StrCpy $ServiceExisted "0"
  nsExec::ExecToStack 'sc query "${SERVICE_NAME}"'
  Pop $0
  Pop $1
  ${If} $0 == 0
    StrCpy $ServiceExisted "1"
    DetailPrint "Stopping existing Carbon service..."
    nsExec::ExecToLog 'sc stop "${SERVICE_NAME}"'
    ; Wait up to 30 seconds for the service process to exit.
    StrCpy $2 0
    ${DoWhile} $2 < 30
      nsExec::ExecToStack 'sc query "${SERVICE_NAME}"'
      Pop $0
      Pop $1
      StrCpy $3 "$1"
      Push $3
      Push "STOPPED"
      Call StrContains
      Pop $4
      ${If} $4 != ""
        ${ExitDo}
      ${EndIf}
      Sleep 1000
      IntOp $2 $2 + 1
    ${Loop}
  ${EndIf}

  ; Lock down %ProgramData%\Carbon to SYSTEM and Administrators.
  ReadEnvStr $ProgramDataDir "ProgramData"
  CreateDirectory "$ProgramDataDir\Carbon"
  nsExec::ExecToLog 'icacls "$ProgramDataDir\Carbon" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"'

  SetOutPath "$INSTDIR"
  File "${CARBON_STAGE_DIR}\carbon.exe"
  File "${CARBON_STAGE_DIR}\carbon-svc.exe"
  File "${CARBON_STAGE_DIR}\LICENSE"
  File "${CARBON_STAGE_DIR}\SHADCN-LICENSE.txt"
  File "${CARBON_STAGE_DIR}\third-party-licenses.txt"

  ; Register on first install, or start the existing service on upgrade.
  ${If} $ServiceExisted == "1"
    DetailPrint "Starting Carbon service..."
    nsExec::ExecToLog 'sc start "${SERVICE_NAME}"'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP|MB_OK "Could not restart the Carbon service (error $0). Check Windows Event Viewer or %ProgramData%\Carbon\logs\service.log."
      Abort
    ${EndIf}
  ${Else}
    DetailPrint "Registering and starting Carbon service..."
    nsExec::ExecToLog '"$INSTDIR\carbon-svc.exe" install'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP|MB_OK "Could not install the Carbon service (error $0)."
      Abort
    ${EndIf}
    WriteRegStr HKCU "${RUN_KEY}" "${APP_NAME}" '"$INSTDIR\carbon.exe" --tray'
  ${EndIf}

  WriteUninstaller "$INSTDIR\Uninstall.exe"

  SetShellVarContext all
  CreateShortCut "$SMPROGRAMS\Carbon.lnk" "$INSTDIR\carbon.exe" "" "$INSTDIR\carbon.exe" 0 "" "" "Carbon protection"

  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0

  WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayName"          "${APP_NAME}"
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayVersion"       "${CARBON_VERSION}"
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "Publisher"            "${APP_PUBLISHER}"
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "InstallLocation"      "$INSTDIR"
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "DisplayIcon"          "$INSTDIR\carbon.exe,0"
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "UninstallString"      '"$INSTDIR\Uninstall.exe"'
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr   HKLM "${UNINSTALL_KEY}" "URLInfoAbout"         "${APP_URL}"
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify"             1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair"             1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "EstimatedSize"        "$0"
SectionEnd

Section "Uninstall"
  DetailPrint "Closing Carbon desktop app..."
  nsExec::ExecToLog 'taskkill /IM carbon.exe /F'

  IfFileExists "$INSTDIR\carbon-svc.exe" 0 +6
    DetailPrint "Removing Carbon service and restoring system settings..."
    nsExec::ExecToLog '"$INSTDIR\carbon-svc.exe" uninstall'
    Pop $0
    ${If} $0 != 0
      MessageBox MB_ICONSTOP|MB_OK "Carbon cleanup did not finish (error $0). Keep Carbon installed and retry as administrator."
      Abort
    ${EndIf}

  SetShellVarContext all
  Delete "$SMPROGRAMS\Carbon.lnk"
  DeleteRegValue HKCU "${RUN_KEY}" "${APP_NAME}"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"

  Delete "$INSTDIR\carbon.exe"
  Delete "$INSTDIR\carbon-svc.exe"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\SHADCN-LICENSE.txt"
  Delete "$INSTDIR\third-party-licenses.txt"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd

; Standard NSIS helper: StrContains (haystack, needle -> result on stack)
Function StrContains
  Exch $1 ; needle
  Exch
  Exch $0 ; haystack
  Push $2
  Push $3
  Push $4
  Push $5
  StrLen $2 $1
  StrCpy $3 0
  loop:
    StrCpy $4 $0 $2 $3
    StrCmp $4 "" notfound
    StrCmp $4 $1 found
    IntOp $3 $3 + 1
    Goto loop
  found:
    StrCpy $5 $1
    Goto done
  notfound:
    StrCpy $5 ""
  done:
    Pop $4
    Pop $3
    Pop $2
    Pop $0
    Pop $1
    Push $5
FunctionEnd
