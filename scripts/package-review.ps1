# Package a clean Windows + macOS colleague review archive (no private manifests, reports, or local paths).
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$dist=Join-Path $root 'dist'
$dir=Join-Path $dist 'Source-Guard'
$runtime=Join-Path $root '.local\portable-node-v22.24.0'
$pkg=Get-Content (Join-Path $root 'package.json') -Raw | ConvertFrom-Json
$archive=Join-Path $dist ("Source-Guard-Review-v$($pkg.version).zip")

$hashes=@{
 'node.exe'='f691be7921d1e32d13307f3ed4ef16958d2ea36b69586c5a51043cbd220ca825'
 'LICENSE'='8cc9bb466b19fc7e7cc99d03e9df1132021fda8b01eea2624c58bb372dbef576'
}
foreach ($file in $hashes.Keys){
 if ((Get-FileHash -LiteralPath (Join-Path $runtime $file) -Algorithm SHA256).Hash -ne $hashes[$file]){throw 'Unexpected runtime'}
}

$files=[ordered]@{}
foreach($name in @(
  '使用说明.md',
  'MAC使用说明.md',
  'Source-Guard.html',
  '主动检查.cmd',
  'review.cmd',
  '主动检查.command',
  'review.sh',
  'README.txt',
  'yaml-LICENSE.txt'
)){
 $source=Join-Path $dir $name
 if((Get-Item -LiteralPath $source).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
 $files[$name]=$source
}

# Never distribute personal manifests or local installation paths.
$files['defense.cjs']=Join-Path $dist 'portable.cjs'
$files['active.example.json']=Join-Path $root 'active.example.json'
$files['suppressions.example.json']=Join-Path $root 'suppressions.example.json'
foreach($name in @('defense.cjs','active.example.json','suppressions.example.json')){
 if((Get-Item -LiteralPath $files[$name]).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Unexpected link'}
}

foreach ($name in @('node.exe','node-LICENSE.txt')){
 $file=if($name -eq 'node.exe'){'node.exe'}else{'LICENSE'}
 $target=Join-Path $dir $name
 if(Test-Path -LiteralPath $target){
   if((Get-Item -LiteralPath $target).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Output link refused'}
   if((Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $hashes[$file]){throw 'Unexpected local runtime'}
 }else{
   [IO.File]::Copy((Join-Path $runtime $file),$target)
 }
 $files[$name]=$target
}

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$pending=Join-Path $dist ([IO.Path]::GetRandomFileName())
$zip=[IO.Compression.ZipFile]::Open($pending,[IO.Compression.ZipArchiveMode]::Create)
try{
 foreach($item in $files.GetEnumerator()){
  [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip,$item.Value,('Source-Guard/'+$item.Key))
 }
}finally{$zip.Dispose()}

if(Test-Path -LiteralPath $archive){
 if((Get-Item -LiteralPath $archive).Attributes -band [IO.FileAttributes]::ReparsePoint){throw 'Output link refused'}
 [IO.File]::Replace($pending,$archive,[NullString]::Value)
}else{
 [IO.File]::Move($pending,$archive)
}
$sha=(Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash
$size=[Math]::Round((Get-Item -LiteralPath $archive).Length / 1MB, 2)
Write-Output "Archive: $archive ($size MB)"
Write-Output "SHA256:  $sha"
