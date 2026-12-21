; One per-user product across stable releases. Build with Build-Installers.ps1.
#define Settings "Software\sskeys\Installer"
#define InstallFolder "{localappdata}\Programs\sskeys"

[Setup]
AppId={{0B69055B-8F43-4517-9F52-1894CF365C72}
AppName=sskeys
AppVersion={#ReleaseVersion}
AppPublisher=50UM3N
AppPublisherURL=https://github.com/50UM3N/sskeys
AppUpdatesURL=https://github.com/50UM3N/sskeys/releases
VersionInfoVersion={#ReleaseVersion}.0
VersionInfoDescription=sskeys installer ({#Arch})
DefaultDirName={#InstallFolder}
DisableDirPage=yes
UsePreviousAppDir=no
UsePreviousTasks=no
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
MinVersion=10.0
#if Arch == "amd64"
SetupArchitecture=x64
ArchitecturesAllowed=x64os
#elif Arch == "arm64"
SetupArchitecture=x86
ArchitecturesAllowed=arm64
#else
#error Unsupported Windows architecture
#endif
ArchitecturesInstallIn64BitMode=win64
WizardStyle=modern dynamic
Compression=lzma2
SolidCompression=yes
OutputBaseFilename=sskeys-windows-{#Arch}-setup
SetupMutex=Local\sskeys-0B69055B-8F43-4517-9F52-1894CF365C72
CloseApplications=no
RestartApplications=no
ChangesEnvironment=yes
UninstallDisplayIcon={app}\sskeys.exe

[Messages]
SelectTasksLabel2=Setup adds sskeys to your user PATH. If enabled, sskeys checks GitHub at startup at most once a day, downloads a new release and installs it after you close sskeys.
FinishedLabel=sskeys is installed for your Windows account.%n%nOpen a new terminal and run sskeys, or open it from the Start menu.
ConfirmUninstall=Remove %1 from this Windows account? Your keys, SSH settings and WireGuard profile will stay on this computer.

[Tasks]
Name: autoupdate; Description: "Automatically check for and install updates when opening sskeys"; Flags: unchecked; Check: not Updating

[Files]
Source: "{#BinaryDir}\sskeys-windows-{#Arch}.exe"; DestDir: "{app}"; DestName: "sskeys.exe"; Flags: ignoreversion
Source: "..\..\THIRD_PARTY_LICENSE.txt"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{userprograms}\sskeys"; Filename: "{app}\sskeys.exe"; WorkingDir: "{%USERPROFILE}"; Check: not Updating

[UninstallDelete]
Type: files; Name: "{app}\sskeys-update.exe"

[Registry]
Root: HKCU; Subkey: "Software\sskeys"; Flags: uninsdeletekeyifempty
Root: HKCU; Subkey: "{#Settings}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "{#Settings}"; ValueType: string; ValueName: InstallDir; ValueData: "{app}"
Root: HKCU; Subkey: "{#Settings}"; ValueType: string; ValueName: Version; ValueData: "v{#ReleaseVersion}"
Root: HKCU; Subkey: "{#Settings}"; ValueType: dword; ValueName: AutoUpdate; ValueData: "{code:AutoUpdateValue}"; Check: not Updating
Root: HKCU; Subkey: "{#Settings}"; ValueType: dword; ValueName: OwnsPath; ValueData: "1"; Check: AddingPath
Root: HKCU; Subkey: "{#Settings}"; ValueType: dword; ValueName: PathWasMissing; ValueData: "{code:MissingPathValue}"; Check: AddingPath
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: Path; ValueData: "{app}{code:PathSeparator}{olddata}"; Flags: preservestringtype; Check: AddingPath

[Code]
#include "user-path.iss"

function OpenProcess(Access: DWORD; InheritHandle: BOOL; ProcessId: DWORD): THandle;
  external 'OpenProcess@kernel32.dll stdcall';
function WaitForSingleObject(Handle: THandle; Milliseconds: DWORD): DWORD;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(Handle: THandle): BOOL;
  external 'CloseHandle@kernel32.dll stdcall';

{ Automatic updates do not change PATH, shortcuts or the user's choices. }
function Updating: Boolean;
var
  I: Integer;
begin
  Result := True;
  for I := 1 to ParamCount do
    if SameText(ParamStr(I), '/UPDATE') then Exit;
  Result := False;
end;

{ Wait only for normal process exit. Never close a running SSH or VPN session. }
function WaitForCLI: Boolean;
var
  Text: String;
  Pid: Int64;
  ProcessHandle: THandle;
begin
  Result := True;
  Text := ExpandConstant('{param:WAITPID|}');
  if Text = '' then Exit;
  Pid := StrToInt64Def(Text, -1);
  Result := False;
  if (Pid <= 0) or (Pid > 4294967295) or (IntToStr(Pid) <> Text) then Exit;
  ProcessHandle := OpenProcess($00100000, False, Pid);
  if ProcessHandle = 0 then begin
    Result := DLLGetLastError = 87;
    Exit;
  end;
  try
    Result := WaitForSingleObject(ProcessHandle, 60000) = 0;
  finally
    CloseHandle(ProcessHandle);
  end;
end;

{ Restore the actual preference from the CLI, including changes since setup. }
procedure InitializeWizard;
var
  Enabled: Cardinal;
begin
  if not Updating and RegQueryDWordValue(HKCU, '{#Settings}', 'AutoUpdate', Enabled)
    and (Enabled = 1) then WizardSelectTasks('autoupdate');
end;

function AutoUpdateValue(Param: String): String;
begin
  if WizardIsTaskSelected('autoupdate') then Result := '1' else Result := '0';
end;

{ Reject abbreviated, malformed or noncanonical installed versions. }
function ValidUpgrade(const Installed: String; AllowRepair: Boolean): Boolean;
var
  Current, Target: Int64;
  Comparison: Integer;
begin
  Result := False;
  if not StrToVersion(Copy(Installed, 2, Length(Installed)), Current) then Exit;
  if 'v' + VersionToStr(Current) <> Installed + '.0' then Exit;
  if not StrToVersion('{#ReleaseVersion}', Target) then Exit;
  Comparison := ComparePackedVersion(Current, Target);
  Result := (Comparison < 0) or (AllowRepair and (Comparison = 0));
end;

{ Validate the final directory, even with /DIR, before touching the installation. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Directory, RegisteredDir, Installed: String;
  Registered: Boolean;
begin
  Result := 'Use the standard sskeys folder in your local Programs directory.';
  Directory := ExpandConstant('{#InstallFolder}');
  if not PathSame(ExpandConstant('{app}'), Directory) then Exit;
  Registered := RegQueryStringValue(HKCU, '{#Settings}', 'InstallDir', RegisteredDir);
  if Registered and not PathSame(RegisteredDir, Directory) then Exit;

  Result := 'This installation cannot be updated. Run the latest sskeys installer to repair it.';
  if Updating and (not Registered or not FileExists(Directory + '\sskeys.exe')) then Exit;
  if Registered then begin
    if not RegQueryStringValue(HKCU, '{#Settings}', 'Version', Installed) then Exit;
    Result := 'Use an installer newer than the installed version of sskeys.';
    if not ValidUpgrade(Installed, not Updating) then Exit;
  end else if FileExists(Directory + '\sskeys.exe') then begin
    Result := 'A separate sskeys.exe already exists in the installation folder. Move it first.';
    Exit;
  end;

  Result := 'Close sskeys before installing this version.';
  if not WaitForCLI then Exit;
  Result := '';
  if not Updating then Result := PreparePath(Directory);
end;
