# Network capture of the real application: every packet of the network cards,
# and the connections of the akiba and lyrebird processes, while the person
# uses fresh test profiles in three passes:
#   direct     two profiles exchange a contact passphrase and messages, no bridge;
#   obfs4      one profile bootstraps through the built-in obfs4 bridges;
#   snowflake  one profile bootstraps through the built-in Snowflake bridges.
# Needs an administrator PowerShell 7 (pktmon). Close the browser, VPN and other
# network applications first. Everything stays in run/capture-app-<date>/,
# ignored by git: all.pcapng, conns.csv, phases.csv and the test profiles.
# Delete that folder after the analysis: it also holds other applications' traffic.
# Usage: pwsh -File scripts/capture-app.ps1                 (administrator)
#        pwsh -File scripts/capture-app.ps1 -Passes obfs4   (some passes only)
#        pwsh -File scripts/capture-app.ps1 -NoCapture      (connections only, no admin rights)
#Requires -Version 7
param(
    [string[]]$Passes = @('direct', 'obfs4', 'snowflake'),
    [switch]$NoCapture,
    [string]$Exe,
    [string]$Lyrebird,
    [int]$IdleSeconds = 30
)
$ErrorActionPreference = 'Stop'
# pwsh -File passes 'a,b' as one string: split it, then check each pass.
$Passes = $Passes -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ }
foreach ($pass in $Passes) {
    if ($pass -notin @('direct', 'obfs4', 'snowflake')) {
        throw "Passage inconnu : $pass (direct, obfs4 ou snowflake)"
    }
}
$repo = Split-Path $PSScriptRoot -Parent
if (-not $Exe) { $Exe = "$repo\target\release\akiba.exe" }
if (-not (Test-Path $Exe)) {
    throw "akiba.exe introuvable ($Exe) : cargo build --release --locked -p akiba-ui --bin akiba, dans $repo"
}
$bridged = $Passes | Where-Object { $_ -ne 'direct' }
if ($bridged) {
    if (-not $Lyrebird) {
        $Lyrebird = "$(Split-Path $repo -Parent)\akiba-ponts\tor-expert-bundle-16.0.4\extrait\tor\pluggable_transports\lyrebird.exe"
    }
    if (-not (Test-Path $Lyrebird)) { throw "lyrebird.exe introuvable ($Lyrebird) : donner son chemin avec -Lyrebird" }
}
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $NoCapture -and -not $admin) { throw 'Il faut un PowerShell 7 administrateur (ou -NoCapture).' }
if (Get-Process -Name akiba, lyrebird -ErrorAction SilentlyContinue) {
    throw 'Akiba ou lyrebird tourne déjà : fermer ses fenêtres avant la capture.'
}

$out = Join-Path $repo "run\capture-app-$(Get-Date -Format 'yyyyMMdd-HHmmss')"
New-Item -ItemType Directory -Path $out | Out-Null
$phases = "$out\phases.csv"
'time,phase' | Out-File $phases -Encoding utf8
function Write-Phase([string]$name, [string]$text) {
    "$((Get-Date).ToString('o')),$name" | Out-File $phases -Append -Encoding utf8
    Write-Host ''
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] $text" -ForegroundColor Cyan
}
# A copy of the application per pass, with lyrebird next to it only for bridges:
# the direct pass then cannot start lyrebird, and target/ stays untouched.
function New-App([string]$name, [bool]$withLyrebird) {
    $dir = New-Item -ItemType Directory -Path "$out\$name\app"
    Copy-Item $Exe $dir
    if ($withLyrebird) { Copy-Item $Lyrebird $dir }
    Join-Path $dir 'akiba.exe'
}
# Starts one test profile; its window is the application's own.
function Start-Profile([string]$app, [string]$pass, [string]$nick) {
    $p = Start-Process $app -PassThru -ArgumentList @('--profile', "`"$out\$pass\$nick`"") `
        -RedirectStandardOutput "$out\$pass\$nick.out" -RedirectStandardError "$out\$pass\$nick.err"
    $script:started += $p
    $p
}
function Wait-Closed([System.Diagnostics.Process[]]$processes) {
    Write-Host 'Ferme la ou les fenêtres d''Akiba quand c''est fait. Le script attend.' -ForegroundColor Yellow
    foreach ($p in $processes) { $p.WaitForExit() }
    # lyrebird is started by Akiba and should end with it; give it a moment.
    Start-Sleep -Seconds 3
}

$started = @()
$watch = $null
$capturing = $false
try {
    if (-not $NoCapture) {
        pktmon filter remove | Out-Null
        # 256 bytes: enough for the names in a DNS query, not for contents.
        pktmon start --capture --comp nics --pkt-size 256 --file-size 2048 --file-name "$out\all.etl" | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "pktmon n'a pas démarré (code $LASTEXITCODE)" }
        $capturing = $true
    }
    $watch = Start-Process pwsh -PassThru -WindowStyle Hidden -ArgumentList @(
        '-NoProfile', '-File', "`"$repo\spikes\tor-onion\scripts\watch-conns.ps1`"",
        '-Out', "`"$out\conns.csv`"", '-Seconds', '7200', '-Names', 'akiba,lyrebird')

    Write-Phase 'idle' "Référence sans Akiba ($IdleSeconds s), ne touche à rien"
    Start-Sleep -Seconds $IdleSeconds

    if ('direct' -in $Passes) {
        Write-Phase 'direct' 'Passage 1 : sans pont, deux profils (kenji et lina)'
        Write-Host @'
Dans chaque fenêtre : crée le profil (kenji dans l'une, lina dans l'autre, un mot
de passe d'essai), puis choisis "Connect directly". Attends que Tor soit connecté.
Ensuite : kenji donne une phrase de contact à lina, comparez le code, confirmez,
puis envoyez un message dans chaque sens. Compte quelques minutes.
'@
        $app = New-App 'direct' $false
        $a = Start-Profile $app 'direct' 'kenji'
        $b = Start-Profile $app 'direct' 'lina'
        Wait-Closed @($a, $b)
    }
    foreach ($kind in @('obfs4', 'snowflake') | Where-Object { $_ -in $Passes }) {
        $label = @{ obfs4 = 'obfs4'; snowflake = 'Snowflake' }[$kind]
        Write-Phase $kind "Passage $label : un profil (noor), ponts intégrés"
        Write-Host @"
Crée le profil noor, puis choisis "Use a bridge", la sorte "$label" et
"Use built-in bridges". Attends que Tor soit connecté, puis encore 2 minutes.
Regarde aussi si une fenêtre noire (console de lyrebird) s'ouvre : note-le.
"@
        $app = New-App $kind $true
        Wait-Closed @(Start-Profile $app $kind 'noor')
    }
    Write-Phase 'end' 'Passages terminés'
}
finally {
    # Only what this script started; lyrebird ends with its akiba.
    foreach ($p in @($started) + @($watch)) {
        if ($p -and -not $p.HasExited) { $p.Kill($true) }
    }
    if ($capturing) {
        pktmon stop | Out-Null
        Write-Host 'Conversion de la capture...'
        pktmon etl2pcap "$out\all.etl" --out "$out\all.pcapng" | Out-Null
        if (Test-Path "$out\all.pcapng") { Remove-Item "$out\all.etl" }
    }
}
if ($capturing) {
    $size = [math]::Round((Get-Item "$out\all.pcapng").Length / 1MB, 1)
    Write-Host "Capture terminée ($size Mo) : $out"
} else {
    Write-Host "Relevé des connexions terminé (sans capture) : $out"
}
Write-Host 'Dis à Claude que la capture est faite, avec ce chemin, et si une fenêtre noire s''est ouverte.'
