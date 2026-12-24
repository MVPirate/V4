param([string]$InstallRoot='E:\Freedom\FreeDom-Analyzer')
$ErrorActionPreference='Stop'
try {
 $root=[IO.Path]::GetFullPath($InstallRoot.Trim().Trim('"')).TrimEnd('\')
 if($root.StartsWith('\\')){throw 'unsafe_path'}
 $manifest=Join-Path $root 'V4-MANIFEST.json'
 $q=$manifest
 while($q){$i=Get-Item -LiteralPath $q -Force;if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_path'};$q=[IO.Path]::GetDirectoryName($q)}
 if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw 'missing_manifest'}
 $stream=[IO.File]::OpenRead($manifest);$hash=[Security.Cryptography.SHA256]::Create()
 try{$h=([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$hash.Dispose();$stream.Dispose()}
 $branch=switch($h){
 'a34443671809ba594a9252b45a298b17c2da5b9aab76becf73fdca5af55eb368' {'from-deploy'}
 '2623ba2a22f558f8c208f4058b347fba4abc3b9b2df63ca582ebdce025ea7bdd' {'from-next'}
 '2df902d0534df670f42f49f7efbc23b16958801cfb015bc0d04f411d17c1fc08' {'from-metadata'}
 '482265b3a1788e8e0a2d0211ccc3d8b455839acb6f9e312a75205c65c7432535' {'from-dashboard'}
 'f2565b4dc847ef65a7a47df70eb37ed7ad13052800490066fc8ef1ea2fb1f6cb' {'from-preflight'}
 '5f8c39f58baa5c10d9c07113c56736d930926cd4be3735948c8b944c9fb57518' {'from-auto'}
 'f4443e91208999d845e180bf03d8f19bbee5ee33d867393d1e2bca7fcdfe8e5b' {'from-auto'}
 default {throw 'unsupported_installation_version'}
 }
 $script=Join-Path $PSScriptRoot ($branch+'\APPLY-UPDATE.ps1')
 $i=Get-Item -LiteralPath $script -Force;if($i.Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'unsafe_path'}
 & $script -InstallRoot $root
 exit $LASTEXITCODE
} catch {Write-Host 'Update stopped: unsupported_installation_version_or_unsafe_path';exit 2}
