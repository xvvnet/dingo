[Setup]
AppId=net.xvv.dingo
AppName=Dingo
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.{#AppBuild}
AppPublisher=Dingo
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
DefaultDirName={autopf}\Dingo
DisableDirPage=yes
UsePreviousAppDir=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
SetupIconFile={#AppSource}\nsh\icon.ico
UninstallDisplayIcon={app}\Dingo.exe
OutputBaseFilename=Dingo-{#AppVersion}-windows-x64-setup
Compression=lzma2/fast
SolidCompression=yes
CloseApplications=yes
RestartApplications=no
ChangesAssociations=yes
WizardStyle=modern

[Files]
Source: "{#AppSource}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{commonprograms}\Dingo"; Filename: "{app}\Dingo.exe"; AppUserModelID: "net.xvv.dingo"

[Registry]
Root: HKLM; Subkey: "Software\Classes\dingo"; ValueType: string; ValueData: "URL:Dingo"; Flags: uninsdeletekey
Root: HKLM; Subkey: "Software\Classes\dingo"; ValueName: "URL Protocol"; ValueType: string; ValueData: ""
Root: HKLM; Subkey: "Software\Classes\dingo\DefaultIcon"; ValueType: string; ValueData: "{app}\Dingo.exe,0"
Root: HKLM; Subkey: "Software\Classes\dingo\shell\open\command"; ValueType: string; ValueData: """{app}\Dingo.exe"" ""%1"""

[Run]
Filename: "{app}\Dingo.exe"; Description: "{cm:LaunchProgram,Dingo}"; Flags: nowait postinstall skipifsilent runasoriginaluser
; Ask the interactive shell to reopen the GUI after an elevated helper update.
Filename: "{win}\explorer.exe"; Parameters: """{app}\Dingo.exe"""; Flags: nowait; Check: IsAppUpdate

[Code]
const
  ServiceKey = 'SYSTEM\CurrentControlSet\Services\DingoService';
  LoginKey = 'Software\Microsoft\Windows\CurrentVersion\Run';
  LinkKey = 'Software\Classes\dingo';

function IsAppUpdate: Boolean;
begin
  Result := WizardSilent and (ExpandConstant('{param:DINGOUPDATE|0}') = '1');
end;

function RunChecked(ProgramName, Args: String): Boolean;
var
  Code: Integer;
begin
  Result := Exec(ProgramName, Args, ExpandConstant('{sys}'), SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
  if not Result then
    Log(Format('Command failed: %s, code %d', [ProgramName, Code]));
end;

function ServiceControl(Args: String): Boolean;
begin
  Result := RunChecked(ExpandConstant('{sys}\sc.exe'), Args);
end;

function ServicePath: String;
begin
  Result := ExpandConstant('{autopf}\Dingo\DingoService.exe');
end;

function OwnService: Boolean;
var
  ImagePath: String;
begin
  Result := RegQueryStringValue(HKLM, ServiceKey, 'ImagePath', ImagePath) and
    (CompareText(ImagePath, '"' + ServicePath + '"') = 0);
end;

function WaitForService(State: String): Boolean;
begin
  Result := RunChecked(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoProfile -NonInteractive -Command "try { (Get-Service DingoService -ErrorAction Stop).WaitForStatus(''' +
    State + ''',[TimeSpan]::FromSeconds(35)) } catch { exit 1 }"');
end;

function StopService: Boolean;
begin
  ServiceControl('stop DingoService');
  Result := WaitForService('Stopped');
  if Result and FileExists(ServicePath) then
    Result := RunChecked(ServicePath, '--repair');
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\Dingo')) <> 0 then
    Result := 'Dingo must be installed in Program Files.'
  else if RegKeyExists(HKLM, ServiceKey) then begin
    if not OwnService then
      Result := 'Another installation owns DingoService.'
    else if not StopService then
      Result := 'Could not stop DingoService and restore network settings.';
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  Created: Boolean;
begin
  if CurStep <> ssPostInstall then Exit;
  Created := not RegKeyExists(HKLM, ServiceKey);
  if Created and not ServiceControl('create DingoService binPath= "\"' + ServicePath + '\"" start= auto DisplayName= "Dingo Tunnel"') then
    RaiseException('Could not register DingoService.');
  if not OwnService or
     not ServiceControl('failure DingoService reset= 86400 actions= restart/3000/restart/10000/restart/30000') or
     not ServiceControl('start DingoService') or not WaitForService('Running') then begin
    if Created and OwnService then begin
      StopService;
      ServiceControl('delete DingoService');
    end;
    RaiseException('Could not start DingoService.');
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Value, Exe: String;
begin
  if (CurUninstallStep = usUninstall) and OwnService then begin
    if not StopService or not ServiceControl('delete DingoService') then
      RaiseException('Could not safely remove DingoService.');
  end;
  if CurUninstallStep <> usPostUninstall then Exit;
  Exe := ExpandConstant('{app}\Dingo.exe');
  if RegQueryStringValue(HKCU, LoginKey, 'net.xvv.dingo', Value) and
     ((CompareText(Value, '"' + Exe + '"') = 0) or (CompareText(Value, Exe) = 0)) then
    RegDeleteValue(HKCU, LoginKey, 'net.xvv.dingo');
  if RegQueryStringValue(HKCU, LinkKey + '\shell\open\command', '', Value) and
     (CompareText(Value, '"' + Exe + '" "%1"') = 0) then
    RegDeleteKeyIncludingSubkeys(HKCU, LinkKey);
end;
