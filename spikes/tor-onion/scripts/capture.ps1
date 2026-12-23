# Full packet capture (spike step 5): every packet of the network cards while
# spike-tor hosts, pings, transfers and uses restricted discovery. Needs an
# administrator PowerShell 7. Everything goes to run/capture-<date>/ (ignored by git).
# Usage: pwsh -File capture.ps1            (administrator)
#        pwsh -File capture.ps1 -NoCapture (same tests, no capture, no admin rights)
param(
    [switch]$NoCapture,
    [string]$Exe,
    [int]$IdleSeconds = 30
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (-not $Exe) {
    # Built in this checkout, or in the main one next to it.
    $repo = Split-Path (Split-Path $root -Parent) -Parent
    $Exe = @("$root\target\release\spike-tor.exe",
        "$(Split-Path $repo -Parent)\akiba\spikes\tor-onion\target\release\spike-tor.exe") |
        Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $Exe) { throw 'spike-tor.exe introuvable : cargo build --release dans spikes/tor-onion' }
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $NoCapture -and -not $admin) { throw 'Il faut un PowerShell administrateur.' }

$out = Join-Path $root "run\capture-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $out | Out-Null
$phases = "$out\phases.csv"
'time,phase' | Out-File $phases -Encoding utf8
function Write-Phase([string]$name, [string]$text) {
    "$((Get-Date).ToString('o')),$name" | Out-File $phases -Append -Encoding utf8
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $text"
}
# Runs one spike-tor command to its end; its output is kept.
function Invoke-Spike([string]$name, [string[]]$arguments) {
    & $Exe --data-dir "$out\$name" @arguments > "$out\$name.out" 2> "$out\$name.err"
    $script:results += [pscustomobject]@{ essai = $name; ok = ($LASTEXITCODE -eq 0) }
}

$results = @()
$service = $null
$watch = $null
$capturing = $false
try {
    if (-not $NoCapture) {
        pktmon filter remove | Out-Null
        # 256 bytes: enough for the names in a DNS query, not for contents.
        pktmon start --capture --comp nics --pkt-size 256 --file-size 2048 --file-name "$out\all.etl" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "pktmon n'a pas demarre (code $LASTEXITCODE)" }
        $capturing = $true
    }
    $watch = Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-File', "`"$PSScriptRoot\watch-conns.ps1`"", '-Out', "`"$out\conns.csv`"", '-Seconds', '1800')

    Write-Phase 'idle' "Référence sans Akiba ($IdleSeconds s)"
    Start-Sleep -Seconds $IdleSeconds

    Write-Phase 'host' 'Lancement du service onion'
    $service = Start-Process $Exe -PassThru -WindowStyle Hidden -ArgumentList @(
        '--data-dir', "`"$out\host`"", 'host') -RedirectStandardOutput "$out\host.out" -RedirectStandardError "$out\host.err"
    $address = $null
    $end = (Get-Date).AddMinutes(5)
    while (-not $address -and (Get-Date) -lt $end -and -not $service.HasExited) {
        Start-Sleep -Seconds 1
        $line = Select-String -Path "$out\host.out" -Pattern 'address=(\S+\.onion)' | Select-Object -First 1
        if ($line) { $address = $line.Matches[0].Groups[1].Value }
    }
    if (-not $address) { throw "le service n'a pas donne d'adresse (voir $out\host.err)" }

    Write-Phase 'ping' 'Messages aller-retour'
    Invoke-Spike 'ping' @('ping', $address, '--count', '50', '--connect-timeout', '20', '--retry-secs', '180')
    Write-Phase 'bulk' 'Transfert de 1 Mo dans chaque sens'
    Invoke-Spike 'bulk' @('bulk', $address, '--connect-timeout', '20', '--retry-secs', '180')
    Write-Phase 'rd-sweep' 'Service a acces restreint'
    Invoke-Spike 'rd-sweep' @('rd-sweep', '--sizes', '50', '--host-dir', "$out\rd-host",
        '--keyed-dir', "$out\rd-key", '--nokey-dir', "$out\rd-nokey")
    Write-Phase 'end' 'Essais terminés'
}
finally {
    # Only what this script started.
    foreach ($process in @($service, $watch)) {
        if ($process -and -not $process.HasExited) { $process.Kill($true) }
    }
    if ($capturing) {
        pktmon stop | Out-Null
        Write-Host 'Conversion de la capture...'
        pktmon etl2pcap "$out\all.etl" --out "$out\all.pcapng" | Out-Null
    }
}
$results | Format-Table | Out-String | Write-Host
if ($capturing) {
    $size = [math]::Round((Get-Item "$out\all.pcapng").Length / 1MB, 1)
    Write-Host "Capture terminée ($size Mo) : $out"
} else {
    Write-Host "Essais sans capture terminés : $out"
}
