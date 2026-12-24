param([string]$InstallRoot='E:\Freedom\FreeDom-Analyzer')
$ErrorActionPreference='Stop'
$ExpectedBaseline='a34443671809ba594a9252b45a298b17c2da5b9aab76becf73fdca5af55eb368'
$ExpectedPatch='82b2e28881656b3c5432aa65463a5c11343f8b1bbb011c059fed3121454b2cc9'
$ExpectedNewManifest='f4443e91208999d845e180bf03d8f19bbee5ee33d867393d1e2bca7fcdfe8e5b'
$AllowedApp=@('app/v4_app.py','app/v4_bootstrap.py','app/v4_diagnostics.py','app/v4_engine.py','app/v4_inventory.py','app/data/catalog-priority/priority-v4.json','app/v4_source_metadata.py','app/v4_dashboard.py','app/v4_sc_oauth.py','app/v4_file_acquisition.py','app/v4_execution_provenance.py','app/v4_auto_inventory.py','app/v4_auto_ui.py','app/v4_transport_local.py')
$AllowedState=@()
$Root=$null;$Lock=$null;$lockHeld=$false;$backup=$null
function Safe([string]$Path,[bool]$MustExist=$true,[bool]$Leaf=$false){
 $p=[IO.Path]::GetFullPath($Path)
 if($p.StartsWith('\\')){throw 'unsafe_path'}
 $first=$null;$q=$p
 while($q){
  $i=Get-Item -LiteralPath $q -Force -ErrorAction SilentlyContinue
  if($i){if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_path'};if($q -eq $p){$first=$i}}
  $q=[IO.Path]::GetDirectoryName($q)
 }
 if($MustExist -and -not $first){throw 'missing_path'}
 if($Leaf -and $first -and $first.PSIsContainer){throw 'missing_file'}
 return $p
}
function Rel([string]$Base,[string]$Name,[bool]$MustExist=$true,[bool]$Leaf=$false){
 if($Name -cnotmatch '^[A-Za-z0-9._/-]+$' -or ($Name.Split('/') -contains '') -or ($Name.Split('/') -contains '..') -or ($Name.Split('/') -contains '.')){throw 'unsafe_manifest'}
 $p=Safe (Join-Path $Base $Name) $MustExist $Leaf
 if(-not $p.StartsWith($Base.TrimEnd('\')+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'unsafe_path'}
 return $p
}
function Hash([string]$Path){
 $stream=[IO.File]::OpenRead((Safe $Path $true $true));$h=[Security.Cryptography.SHA256]::Create()
 try{([BitConverter]::ToString($h.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose();$stream.Dispose()}
}
function ReadJson([string]$Path,[long]$Cap=1048576){
 $p=Safe $Path $true $true
 if((Get-Item -LiteralPath $p -Force).Length -gt $Cap){throw 'wrong_manifest'}
 return (Get-Content -Raw -Encoding UTF8 -LiteralPath $p|ConvertFrom-Json)
}
function ManifestMap($m){
 if($m.product -cne 'FreeDom-Analyzer-V4' -or $m.schema -ne 4 -or -not $m.files){throw 'wrong_manifest'}
 $seen=@{};foreach($e in $m.files){
  $r=[string]$e.path;$null=Rel $Root $r $false $true
  if($seen.ContainsKey($r) -or $r -eq 'V4-MANIFEST.json' -or $e.sha256 -cnotmatch '^[0-9a-f]{64}$' -or $null -eq $e.bytes -or [long]$e.bytes -lt 0){throw 'unsafe_manifest'}
  $seen[$r]=$e
 }
 foreach($r in @('START.bat','DIAGNOSTICS.bat','app/v4_app.py','app/v4_control_pipeline.py','app/v4_wikimedia_dns.py','app/v4_ssh_route.py')){if(-not $seen.ContainsKey($r)){throw 'wrong_manifest'}}
 return $seen
}
function CheckInstalled($Map){
 foreach($r in $Map.Keys){$f=Rel $Root $r $true $true;$e=$Map[$r];if((Hash $f) -cne $e.sha256 -or (Get-Item -LiteralPath $f -Force).Length -ne [long]$e.bytes){throw 'installation_hash_mismatch'}}
 # Reject unknown executable material in the launch root/app (same trust boundary as START).
 foreach($dir in @($Root,(Join-Path $Root 'app'))){
  $items=if($dir -eq $Root){Get-ChildItem -LiteralPath $dir -Force -File}else{Get-ChildItem -LiteralPath $dir -Force -Recurse}
  foreach($i in $items){
   if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_path'}
   if(-not $i.PSIsContainer -and $i.Extension.ToLowerInvariant() -in @('.py','.ps1','.bat','.cmd','.dll','.pyd','.exe','.pth')){
    $r=$i.FullName.Substring($Root.Length+1).Replace('\','/');if(-not $Map.ContainsKey($r)){throw 'unknown_executable'}
   }
  }
 }
}
function NoRunning(){
 try{$ps=Get-CimInstance -ClassName Win32_Process -Property Name,ProcessId,CommandLine -ErrorAction Stop}catch{throw 'running_check_unavailable'}
 foreach($p in $ps){
  if($p.ProcessId -eq $PID -or $p.Name -notmatch '^(pythonw?|powershell|pwsh|cmd)\.exe$' -or -not $p.CommandLine){continue}
  $line=[string]$p.CommandLine
  if($line.IndexOf($Root,[StringComparison]::OrdinalIgnoreCase) -ge 0 -and $line -match '(?i)(v4_app\.py|v4_v3_bridge\.py|v4_launch\.ps1|START\.bat|DIAGNOSTICS\.bat|v4_ssh_route\.py|v4_control_pipeline\.py|v4_catalog_sync\.py)'){throw 'v4_running_close_start_first'}
 }
}
function EnsureParent([string]$p){
 $d=[IO.Path]::GetDirectoryName($p);$null=Safe $d $false
 if(-not(Test-Path -LiteralPath $d -PathType Container)){
  if(Test-Path -LiteralPath $d){throw 'unsafe_path'}
  # Only controlled, exact newly introduced immutable snapshot directory.
  if($d -cne (Join-Path $Root 'app\data\catalog-priority')){throw 'unsafe_path'}
  $null=Safe ([IO.Path]::GetDirectoryName($d));[IO.Directory]::CreateDirectory($d)|Out-Null
  $script:createdDirs.Add($d)
 }
}
function CheckExistingEndpoint(){
 # Read-only policy check; no endpoint or CA files are in the update payload.
 $p=Rel $Root 'State/v4-endpoint.json' $true $true;$ca=Rel $Root 'State/v4-coordinator-ca.pem' $true $true
 $e=ReadJson $p 16384
 $names=@($e.PSObject.Properties.Name)
 if($names.Count -ne 6 -or @($names|Where-Object {$_ -cnotin @('schema','deployment_approved','remote_port','local_port','catalog_scope','ca_sha256')}).Count -ne 0 -or $e.schema -ne 4 -or $e.deployment_approved -isnot [bool] -or -not $e.deployment_approved -or $e.remote_port -ne 18763 -or $e.local_port -ne 18763 -or $e.catalog_scope -cne 'licensed_test' -or $e.ca_sha256 -cnotmatch '^[0-9a-f]{64}$' -or $e.ca_sha256 -cne (Hash $ca)){throw 'invalid_endpoint'}
}
function WriteAtomic([string]$Src,[string]$Dst,[string]$NewHash,[string]$OldHash){
 EnsureParent $Dst;$tmp=$Dst+'.deploy-'+[Guid]::NewGuid().ToString('N')+'.tmp'
 try{
  $null=Safe $Dst $false $true
  [IO.File]::Copy($Src,$tmp,$false)
  if((Hash $tmp) -cne $NewHash){throw 'patch_hash_mismatch'}
  if([string]::IsNullOrEmpty($OldHash)){
   if(Test-Path -LiteralPath $Dst){throw 'unexpected_file'}
   [IO.File]::Move($tmp,$Dst)
  }else{
   if((Hash $Dst) -cne $OldHash){throw 'installation_hash_mismatch'}
   [IO.File]::Replace($tmp,$Dst,[NullString]::Value,$true)
  }
 }finally{if(Test-Path -LiteralPath $tmp){$null=Safe $tmp $true $true;[IO.File]::Delete($tmp)}}
}
try{
 $Root=Safe ([IO.Path]::GetFullPath($InstallRoot.Trim().Trim('"')).TrimEnd('\'))
 if(-not(Test-Path -LiteralPath $Root -PathType Container)){throw 'wrong_installation_root'}
 $package=Safe $PSScriptRoot;$payload=Safe (Join-Path $package 'payload')
 if($package -eq $Root -or $package.StartsWith($Root+'\',[StringComparison]::OrdinalIgnoreCase)){throw 'extract_update_outside_installation'}
 $patchFile=Rel $package 'PATCH.json' $true $true
 if((Hash $patchFile) -cne $ExpectedPatch){throw 'patch_hash_mismatch'}
 $patch=ReadJson $patchFile
 if($patch.schema -ne 1 -or $patch.product -cne 'FreeDom-Analyzer-V4-Auto-Local-Update' -or $patch.baseline -cne $ExpectedBaseline -or $patch.new_manifest -cne $ExpectedNewManifest){throw 'wrong_patch'}
 $baseManifest=Rel $package 'BASELINE-MANIFEST.json' $true $true
 if((Hash $baseManifest) -cne $ExpectedBaseline){throw 'patch_hash_mismatch'}
 $newManifest=Rel $payload 'V4-MANIFEST.json' $true $true
 if((Hash $newManifest) -cne $ExpectedNewManifest){throw 'patch_hash_mismatch'}
 $base=ManifestMap (ReadJson $baseManifest);$new=ManifestMap (ReadJson $newManifest)
 $entries=@($patch.files);$states=@($patch.state)
 if($entries.Count -ne $AllowedApp.Count -or $states.Count -ne $AllowedState.Count){throw 'wrong_patch'}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($f in $entries){
  $r=[string]$f.path;if($r -cnotin $AllowedApp -or -not $seen.Add($r) -or $f.new_sha -cnotmatch '^[a-f0-9]{64}$' -or -not $new.ContainsKey($r)){throw 'wrong_patch'}
  if($base.ContainsKey($r)){if($base[$r].sha256 -cne $f.old_sha){throw 'wrong_patch'}}elseif($null -ne $f.old_sha){throw 'wrong_patch'}
  $src=Rel $payload $r $true $true
  if((Hash $src) -cne $f.new_sha -or $new[$r].sha256 -cne $f.new_sha -or $new[$r].bytes -ne $f.bytes -or (Get-Item -LiteralPath $src).Length -ne [long]$f.bytes){throw 'patch_hash_mismatch'}
 }
 foreach($r in $base.Keys){if(-not $new.ContainsKey($r)){throw 'wrong_patch'};if(-not $seen.Contains($r) -and ($base[$r].sha256 -cne $new[$r].sha256 -or $base[$r].bytes -ne $new[$r].bytes)){throw 'wrong_patch'}}
 foreach($r in $new.Keys){if(-not $base.ContainsKey($r) -and -not $seen.Contains($r)){throw 'wrong_patch'}}
 foreach($f in $states){
  $r=[string]$f.path;if($r -cnotin $AllowedState -or -not $seen.Add($r) -or $f.new_sha -cnotmatch '^[a-f0-9]{64}$'){throw 'wrong_patch'}
  $src=Rel $payload $r $true $true;if((Hash $src) -cne $f.new_sha -or (Get-Item -LiteralPath $src).Length -ne [long]$f.bytes){throw 'patch_hash_mismatch'}
 }
 if($states.Count -ne 0){throw 'wrong_patch'}
 $manifest=Rel $Root 'V4-MANIFEST.json' $true $true;$hash=Hash $manifest
 $already=$hash -ceq $ExpectedNewManifest
 if(-not $already -and $hash -cne $ExpectedBaseline){throw 'unsupported_installation_version'}
 $marker=ReadJson (Rel $Root 'State/V4-ISOLATED.json' $true $true) 4096
 if($marker.product -cne 'FreeDom-Analyzer-V4' -or $marker.schema -ne 4 -or $marker.isolation -cne 'private-v4'){throw 'wrong_state_marker'}
 # Accepted Control Hotfix has an existing lock file. No State data or settings are written here.
 NoRunning
 $lf=Rel $Root 'State/app.lock' $true $true
 try{$Lock=[IO.File]::Open($lf,[IO.FileMode]::Open,[IO.FileAccess]::ReadWrite,[IO.FileShare]::ReadWrite);$Lock.Lock(0,1);$lockHeld=$true}catch{throw 'v4_running_close_start_first'}
 NoRunning
 CheckExistingEndpoint
 CheckInstalled $(if($already){$new}else{$base})
 $todo=[Collections.Generic.List[object]]::new()
 if(-not $already){foreach($f in $entries){
  $dst=Rel $Root $f.path $false $true
  if($null -eq $f.old_sha){if(Test-Path -LiteralPath $dst){throw 'unexpected_file'}}elseif((Hash $dst) -cne $f.old_sha){throw 'installation_hash_mismatch'}
  $todo.Add($f)
 }}
 foreach($f in $states){
  $dst=Rel $Root $f.path $false $true
  if(Test-Path -LiteralPath $dst){if((Hash $dst) -cne $f.new_sha){throw 'state_public_conflict'}}else{$todo.Add([pscustomobject]@{path=$f.path;old_sha=$null;new_sha=$f.new_sha;bytes=$f.bytes})}
 }
 if(-not $already){$todo.Add([pscustomobject]@{path='V4-MANIFEST.json';old_sha=$ExpectedBaseline;new_sha=$ExpectedNewManifest;bytes=(Get-Item -LiteralPath $newManifest).Length})}
 if($todo.Count -eq 0){Write-Host 'V4 Auto Local Update already installed. No files changed.';exit 0}
 $backup=Join-Path $Root ('V4-auto-local-backup-'+[DateTime]::UtcNow.ToString('yyyyMMdd-HHmmssfff')+'-'+[Guid]::NewGuid().ToString('N').Substring(0,8))
 if(Test-Path -LiteralPath $backup){throw 'unexpected_file'}
 [IO.Directory]::CreateDirectory($backup)|Out-Null;$backup=Safe $backup
 # Save every previous version before any change, and verify every backup hash.
 foreach($f in $todo){if($null -ne $f.old_sha){
  $dst=Rel $Root $f.path $true $true;$bak=Rel $backup $f.path $false $true
  [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($bak))|Out-Null
  [IO.File]::Copy($dst,$bak,$false);if((Hash $bak) -cne $f.old_sha){throw 'backup_hash_mismatch'}
 }}
 $applied=[Collections.Generic.List[object]]::new();$script:createdDirs=[Collections.Generic.List[string]]::new()
 try{
  foreach($f in $todo){
   $dst=Rel $Root $f.path $false $true;$src=Rel $payload $f.path $true $true
   WriteAtomic $src $dst $f.new_sha $f.old_sha
   $applied.Add($f)
  }
  if((Hash $manifest) -cne $ExpectedNewManifest){throw 'installation_hash_mismatch'}
  CheckInstalled $new
  foreach($f in $states){if((Hash (Rel $Root $f.path $true $true)) -cne $f.new_sha){throw 'state_public_conflict'}}
 }catch{
  # Never delete or overwrite a changed file during rollback; retain the backup for manual recovery.
  for($i=$applied.Count-1;$i -ge 0;$i--){
   $f=$applied[$i];$dst=Rel $Root $f.path $true $true
   if((Hash $dst) -cne $f.new_sha){throw 'rollback_conflict'}
   if($null -eq $f.old_sha){[IO.File]::Delete($dst)}else{
    $bak=Rel $backup $f.path $true $true;if((Hash $bak) -cne $f.old_sha){throw 'rollback_conflict'}
    WriteAtomic $bak $dst $f.old_sha $f.new_sha
   }
  }
  for($i=$script:createdDirs.Count-1;$i -ge 0;$i--){$d=Safe $script:createdDirs[$i];if(-not(Get-ChildItem -LiteralPath $d -Force)){[IO.Directory]::Delete($d,$false)}}
  CheckInstalled $(if($already){$new}else{$base})
  throw 'patch_rolled_back'
 }
 Write-Host 'V4 Auto Local Update installed. Existing State, Control, VPN, V3, keys, TLS endpoint and settings unchanged. Open START.bat again.'
 exit 0
}catch{
 $codes=@('unsafe_path','missing_path','missing_file','wrong_manifest','unsafe_manifest','wrong_installation_root','extract_update_outside_installation','wrong_patch','patch_hash_mismatch','installation_hash_mismatch','unsupported_installation_version','wrong_state_marker','v4_running_close_start_first','running_check_unavailable','unexpected_file','state_public_conflict','invalid_public_ca','invalid_endpoint','backup_hash_mismatch','patch_rolled_back','rollback_conflict','unknown_executable')
 $msg=$_.Exception.Message;if($msg -cnotin $codes){$msg='patch_application_failed'}
 Write-Host ('Update stopped: '+$msg)
 if($backup){Write-Host ('Backup: '+[IO.Path]::GetFileName($backup))}
 exit 2
}finally{if($Lock){if($lockHeld){try{$Lock.Unlock(0,1)}catch{}};$Lock.Dispose()}}