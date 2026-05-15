; Jump - Inno Setup Script
; Professional Windows Installer — Neural Defense Platform v4.1

[Setup]
AppId={{D3B3A3A3-0000-4454-BD3A-69ADE5A3BAB3}
AppName=Jump
AppVersion=4.1.0
AppPublisher=Jump Security
AppPublisherURL=https://jumpai.io
DefaultDirName={autopf}\JumpAI
DefaultGroupName=Jump
AllowNoIcons=yes
LicenseFile=TERMS_AND_CONDITIONS.md
OutputDir=.
OutputBaseFilename=Jump_Cloud_Setup_v4
Compression=lzma
SolidCompression=yes
WizardStyle=modern
SetupIconFile=jump_icon.ico
WizardImageFile=jump_wizard_bg.bmp
WizardSmallImageFile=jump_header.bmp

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; ── Core Agent ──────────────────────────────────────────────
Source: "agent_v4.py";                  DestDir: "{app}"; Flags: ignoreversion
Source: "cloud_db_manager.py";          DestDir: "{app}"; Flags: ignoreversion
Source: "scoring_engine.py";            DestDir: "{app}"; Flags: ignoreversion

; ── Trace Defense Modules ───────────────────────────────────
Source: "pol_engine.py";                DestDir: "{app}"; Flags: ignoreversion
Source: "autonomous_response.py";       DestDir: "{app}"; Flags: ignoreversion
Source: "TRACE\*";                  DestDir: "{app}\TRACE"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "strategic_response_center.py"; DestDir: "{app}"; Flags: ignoreversion

; ── GUI & Launcher ──────────────────────────────────────────
Source: "gui_launcher.py";              DestDir: "{app}"; Flags: ignoreversion
Source: "launcher.py";                  DestDir: "{app}"; Flags: ignoreversion
Source: "start_jump.bat";               DestDir: "{app}"; Flags: ignoreversion

; ── Config & Keys ───────────────────────────────────────────
Source: ".env";                         DestDir: "{app}"; Flags: ignoreversion
Source: "zero_trust_config.json";       DestDir: "{app}"; Flags: ignoreversion
Source: "requirements.txt";             DestDir: "{app}"; Flags: ignoreversion

; ── Branding Assets ─────────────────────────────────────────
Source: "jump_icon.ico";                DestDir: "{app}"; Flags: ignoreversion
Source: "jump_wizard_bg.bmp";           DestDir: "{app}"; Flags: ignoreversion
Source: "jump_header.bmp";              DestDir: "{app}"; Flags: ignoreversion

; ── Bundled Python (Portable Environment) ───────────────────
Source: "python\*"; DestDir: "{app}\python"; Flags: ignoreversion recursesubdirs createallsubdirs

; ── React Dashboard (Production Build) ──────────────────────
; ── Primary Executable (Bundled by PyInstaller) ─────────────────
Source: "py_dist\Jump.exe";              DestDir: "{app}"; Flags: ignoreversion

; ── Web Dashboard (React Build) ────────────────────────────────
Source: "dist\*";                        DestDir: "{app}\dist"; Flags: ignoreversion recursesubdirs createallsubdirs

; ── Configuration ──────────────────────────────────────────────
Source: ".env";                         DestDir: "{app}"; Flags: ignoreversion

[Icons]
; Primary shortcut → The compiled EXE
Name: "{group}\Jump Autonomous Defense"; Filename: "{app}\Jump.exe"; WorkingDir: "{app}"; IconFilename: "{app}\jump_icon.ico"
Name: "{autodesktop}\Jump";             Filename: "{app}\Jump.exe"; WorkingDir: "{app}"; Tasks: desktopicon; IconFilename: "{app}\jump_icon.ico"

[Run]
Filename: "{app}\Jump.exe"; Description: "Launch Jump Autonomous Defense"; Flags: postinstall nowait skipifsilent


