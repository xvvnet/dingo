# Package the normal-user UI and the SCM service into a single machine-wide install.
[CmdletBinding()]
param([switch]$PrepareOnly)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$tools = Join-Path $root 'target\windows-tools'
$wintun = Join-Path $tools 'wintun\bin\amd64\wintun.dll'

function Get-VerifiedFile([string]$Name, [string]$Url, [string]$Digest) {
    $path = Join-Path $tools $Name
    if (!(Test-Path $path)) { Invoke-WebRequest -Uri $Url -OutFile $path }
    if ((Get-FileHash $path -Algorithm SHA256).Hash -ne $Digest) {
        throw "SHA256 mismatch for $Name"
    }
    return $path
}

if ($PrepareOnly) {
    New-Item -ItemType Directory -Force -Path $tools | Out-Null
    $zip = Get-VerifiedFile 'wintun.zip' 'https://www.wintun.net/builds/wintun-0.14.1.zip' '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'
    Expand-Archive -Path $zip -DestinationPath $tools -Force
    if (!(Test-Path $wintun)) { throw 'Wintun for x64 is missing' }
    if ($env:GITHUB_ENV) { "MEOW_WINTUN_DLL=$wintun" >> $env:GITHUB_ENV }
    $setup = Get-VerifiedFile 'inno.exe' 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe' 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'
    $argsList = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/CURRENTUSER', "/DIR=""$tools\inno""")
    $result = Start-Process $setup -ArgumentList $argsList -PassThru -Wait
    if ($result.ExitCode -ne 0) { throw "Inno Setup failed with $($result.ExitCode)" }
    return
}

$config = Get-Content -Raw nsh.json | ConvertFrom-Json
$version = $config.version
if ($version -notmatch '^\d+\.\d+\.\d+$') { throw 'Invalid app version' }
$app = Join-Path $root '.nsh\out\Dingo'
$dist = Join-Path $root 'target\windows-dist'
New-Item -ItemType Directory -Force -Path $dist | Out-Null
Copy-Item "$env:CARGO_TARGET_DIR\release\DingoService.exe" $app
Copy-Item "$env:CARGO_TARGET_DIR\release\DingoUpdate.exe" $app
Copy-Item $wintun $app
Copy-Item "$tools\wintun\LICENSE.txt" "$app\LICENSE.wintun.txt"
Copy-Item LICENSE $app
Copy-Item "$env:CARGO_TARGET_DIR\release\ServiceNotices.txt" $app
# A clean Windows 11 install may have the UCRT but no MSVC runtime.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
if (!$vs) { throw 'Could not locate Visual Studio C++ redistributables' }
$crt = Get-Item "$vs\VC\Redist\MSVC\*\x64\Microsoft.VC*.CRT" |
    Sort-Object { [version]$_.Parent.Parent.Name } -Descending | Select-Object -First 1
if (!$crt) { throw 'No x64 release CRT was found' }
Copy-Item "$($crt.FullName)\*.dll" $app
foreach ($file in @('Dingo.exe', 'DingoService.exe', 'DingoUpdate.exe', 'wintun.dll', 'vcruntime140.dll',
                    'ThirdPartyNotices.txt', 'ServiceNotices.txt', 'nsh\app.json', 'nsh\icon.ico')) {
    if (!(Test-Path "$app\$file")) { throw "Missing $file" }
}
$metadata = Get-Content -Raw "$app\nsh\app.json" | ConvertFrom-Json
if ($metadata.id -cne $config.id -or $metadata.version -cne $version) {
    throw 'Windows GUI and installer versions differ'
}
$python = Get-Command python -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$python) { $python = Get-Command python3 -ErrorAction SilentlyContinue | Select-Object -First 1 }
if (!$python) { throw 'Python 3 is required to verify packaged capabilities' }
$pythonPath = $python.Source
& $pythonPath -X utf8 (Join-Path $root 'scripts\capabilities-ci\verify-capabilities.py') $app --target windows --nsh-json (Join-Path $root 'nsh.json') --if-declared
if ($LASTEXITCODE) { throw 'Packaged capabilities do not match nsh.json' }
if ($env:DINGO_UPDATE_URL) {
    $feed = Get-Content -Raw "$app\nsh\assets\nsh-updater.json" | ConvertFrom-Json
    if ($feed.id -cne $config.id -or $feed.version -cne $version -or $feed.build -ne $config.build -or
        $feed.url -cne $env:DINGO_UPDATE_URL -or $feed.publicKey -cne $env:DINGO_UPDATE_KEY) {
        throw 'The Windows update configuration does not match this build'
    }
}
& "$tools\inno\ISCC.exe" /Qp "/DAppSource=$app" "/DAppVersion=$version" "/DAppBuild=$($config.build)" "/O$dist" platform\windows\installer\Dingo.iss
if ($LASTEXITCODE) { throw 'Windows installer compilation failed' }
$installer = Join-Path $dist "Dingo-$version-windows-x64-setup.exe"
Compress-Archive -LiteralPath $installer -DestinationPath "$dist\Dingo-$version-windows-x86_64.zip" -CompressionLevel NoCompression -Force
