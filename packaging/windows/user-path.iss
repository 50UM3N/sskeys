{ Only the user's raw PATH is changed. Preserve its type and existing expressions.
  Track ownership so uninstall never removes a pre-existing PATH entry. }
const
  RegString = 1;
  RegExpandString = 2;
  ReadRawString = $10000006; { RRF_NOEXPAND | RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ }
var
  AddToPath, PathMissing, PathEmpty: Boolean;

function RegGetValue(Root: HKEY; Key, Name: String; Flags: DWORD; var Kind: DWORD;
  Data: NativeUInt; var Size: DWORD): LongInt;
  external 'RegGetValueW@advapi32.dll stdcall';

function ReadPath(var Value: String; var Kind: DWORD): Boolean;
var
  Status: LongInt;
  Size: DWORD;
begin
  Value := '';
  Status := RegGetValue(HKCU, 'Environment', 'Path', ReadRawString, Kind, 0, Size);
  if Status = 2 then begin
    Kind := 0; { ERROR_FILE_NOT_FOUND }
    Result := True;
  end else
    Result := (Status = 0) and ((Kind = RegString) or (Kind = RegExpandString))
      and RegQueryStringValue(HKCU, 'Environment', 'Path', Value);
end;

function ContainsDirectory(const Value, Directory: String; Expand: Boolean): Boolean;
var
  Entries: TArrayOfString;
  I: Integer;
  Entry: String;
begin
  Entries := StringSplit(Value, [';'], stAll);
  Result := True;
  for I := 0 to GetArrayLength(Entries) - 1 do begin
    Entry := UpperCase(RemoveQuotes(Trim(Entries[I])));
    if Expand then begin
      StringChangeEx(Entry, '%LOCALAPPDATA%', ExpandConstant('{localappdata}'), True);
      StringChangeEx(Entry, '%USERPROFILE%', ExpandConstant('{%USERPROFILE}'), True);
    end;
    if PathSame(RemoveBackslashUnlessRoot(PathNormalizeSlashes(Entry)), Directory) then Exit;
  end;
  Result := False;
end;

function PreparePath(const Directory: String): String;
var
  Value: String;
  Kind: DWORD;
begin
  Result := 'Setup cannot safely add this directory to your user PATH.';
  if (Pos(';', Directory) > 0) or (Pos('%', Directory) > 0) then Exit;
  if not ReadPath(Value, Kind) then Exit;
  AddToPath := not ContainsDirectory(Value, Directory, Kind = RegExpandString);
  PathMissing := Kind = 0;
  PathEmpty := Value = '';
  if AddToPath and (Length(Value) + Length(Directory) + 1 > 32766) then Exit;
  Result := '';
end;

function AddingPath: Boolean;
begin
  Result := AddToPath;
end;

function MissingPathValue(Param: String): String;
begin
  if PathMissing then Result := '1' else Result := '0';
end;

function PathSeparator(Param: String): String;
begin
  if PathEmpty then Result := '' else Result := ';';
end;

{ Remove only one literal entry. Keep any other entries and separators verbatim. }
function RemoveEntry(var Value: String; const Directory: String): Boolean;
var
  Entries: TArrayOfString;
  I, J: Integer;
begin
  Result := False;
  Entries := StringSplit(Value, [';'], stAll);
  for I := 0 to GetArrayLength(Entries) - 1 do
    if PathSame(Entries[I], Directory) then begin
      for J := I to GetArrayLength(Entries) - 2 do Entries[J] := Entries[J + 1];
      SetArrayLength(Entries, GetArrayLength(Entries) - 1);
      Value := StringJoin(';', Entries);
      Result := True;
      Exit;
    end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Value: String;
  Kind, Owned, WasMissing: DWORD;
begin
  if CurUninstallStep <> usUninstall then Exit;
  if not RegQueryDWordValue(HKCU, '{#Settings}', 'OwnsPath', Owned) or (Owned <> 1) then Exit;
  if not ReadPath(Value, Kind) or not RemoveEntry(Value, ExpandConstant('{app}')) then Exit;
  if (Value = '') and RegQueryDWordValue(HKCU, '{#Settings}', 'PathWasMissing', WasMissing)
      and (WasMissing = 1) then
    RegDeleteValue(HKCU, 'Environment', 'Path')
  else if Kind = RegString then
    RegWriteStringValue(HKCU, 'Environment', 'Path', Value)
  else if Kind = RegExpandString then
    RegWriteExpandStringValue(HKCU, 'Environment', 'Path', Value);
end;
