# Exercise the final installer on a clean, disposable Windows runner. Never start a tunnel here.
$ErrorActionPreference = 'Stop'
$app = Join-Path $env:ProgramFiles 'Dingo'
$service = 'DingoService'
$protocol = 'HKLM:\SOFTWARE\Classes\dingo\shell\open\command'
if ($env:GITHUB_ACTIONS -ne 'true' -or (Test-Path $app) -or
    (Get-Service $service -ErrorAction SilentlyContinue) -or (Test-Path $protocol)) {
    throw 'Expected a clean Windows Actions runner'
}

function Invoke-Setup([string]$File, [string]$Stage) {
    $log = Join-Path $env:RUNNER_TEMP "dingo-$Stage.log"
    $options = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=""$log""")
    $process = Start-Process $File -ArgumentList $options -PassThru -Wait
    if ($process.ExitCode) {
        Get-Content $log -Tail 35
        throw "$Stage failed ($($process.ExitCode))"
    }
}

$version = (Get-Content -Raw nsh.json | ConvertFrom-Json).version
$setup = "target\windows-dist\Dingo-$version-windows-x64-setup.exe"
foreach ($stage in 'install', 'upgrade') {
    Invoke-Setup $setup $stage
    $entry = Get-CimInstance Win32_Service -Filter "Name='$service'"
    if ($entry.State -ne 'Running' -or $entry.StartName -ne 'LocalSystem' -or
        $entry.PathName -ne ('"' + $app + '\DingoService.exe"')) {
        throw "$stage did not start the expected service"
    }
    if ((Get-Item $protocol).GetValue('') -ne ('"' + $app + '\Dingo.exe" "%1"')) {
        throw 'The dingo:// protocol is not registered correctly'
    }
    foreach ($file in 'Dingo.exe', 'DingoService.exe', 'DingoUpdate.exe', 'wintun.dll') {
        if ((Get-FileHash "$app\$file").Hash -ne (Get-FileHash ".nsh\out\Dingo\$file").Hash) {
            throw "$file differs from the build"
        }
    }
    Write-Host "$stage OK"
}
Invoke-Setup "$app\unins000.exe" 'uninstall'
if ((Get-Service $service -ErrorAction SilentlyContinue) -or
    (Test-Path "$app\Dingo.exe") -or (Test-Path $protocol)) {
    throw 'Uninstaller left a service, executable or URL handler behind'
}
