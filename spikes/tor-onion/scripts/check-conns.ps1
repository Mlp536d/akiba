# Compare every remote address seen by watch-conns.ps1 with the Tor relays
# known to arti: the cached consensuses of all instances, plus the directory
# authorities and fallback directories compiled into arti (fallback_dirs.rs and
# authority.rs of tor-dircommon, or tor-guardmgr/tor-dirmgr in older arti).
# Usage: pwsh -File check-conns.ps1 -Csv run/conns.csv -RunDir run -CrateDirs "<crate dir>;<crate dir>"
param(
    [Parameter(Mandatory = $true)][string]$Csv,
    [Parameter(Mandatory = $true)][string]$RunDir,
    [Parameter(Mandatory = $true)][string]$CrateDirs
)
$relays = @{}
$consensusFiles = Get-ChildItem -Path $RunDir -Recurse -File -Filter 'con_microdesc_*' -ErrorAction SilentlyContinue
foreach ($f in $consensusFiles) {
    foreach ($line in [System.IO.File]::ReadLines($f.FullName)) {
        if ($line.StartsWith('r ')) {
            $parts = $line.Split(' ')
            # r <nickname> <identity> <date> <time> <IPv4> <ORPort> <DirPort>
            $relays["$($parts[5])"] = 'consensus'
        }
    }
}
$builtin = @{}
$sources = foreach ($d in $CrateDirs.Split(";")) { Get-ChildItem -Path $d -Recurse -File | Where-Object { $_.Name -in @('fallback_dirs.rs', 'authority.rs') } }
foreach ($src in $sources.FullName) {
    $text = Get-Content -Raw $src
    foreach ($m in [regex]::Matches($text, '(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d+')) { $builtin[$m.Groups[1].Value] = 'builtin' }
    foreach ($m in [regex]::Matches($text, '\[([0-9a-fA-F:]+)\]:\d+')) { $builtin[$m.Groups[1].Value.ToLower()] = 'builtin' }
}
$rows = Import-Csv $Csv | Where-Object { $_.time -notlike '#*' }
$tcp = $rows | Where-Object { $_.proto -eq 'tcp' -and $_.remote_addr -and $_.remote_addr -notin @('0.0.0.0', '::') }
$udp = $rows | Where-Object { $_.proto -eq 'udp' }
$mods = $rows | Where-Object { $_.proto -eq 'module' } | Select-Object -ExpandProperty local -Unique
$remotes = $tcp | Group-Object remote_addr, remote_port | ForEach-Object { $_.Group[0] }
$loop = @(); $inCons = @(); $inBuiltin = @(); $other = @()
foreach ($r in $remotes) {
    $ip = $r.remote_addr.ToLower()
    if ($ip -eq '127.0.0.1' -or $ip -eq '::1') { $loop += $r }
    elseif ($relays.ContainsKey($ip)) { $inCons += $r }
    elseif ($builtin.ContainsKey($ip)) { $inBuiltin += $r }
    else { $other += $r }
}
"consensus files: $($consensusFiles.Count), relay IPv4 addresses: $($relays.Count), built-in authority/fallback addresses: $($builtin.Count)"
"processes observed: $(($rows | Select-Object -ExpandProperty pid -Unique).Count)"
"distinct remote TCP endpoints: $($remotes.Count)"
"  in a cached consensus: $($inCons.Count)"
"  built-in authorities or fallbacks only: $($inBuiltin.Count)"
"  loopback: $($loop.Count)"
"  OTHER (not a known relay): $($other.Count)"
foreach ($o in $other) { "    $($o.process) pid=$($o.pid) $($o.remote_addr):$($o.remote_port) $($o.state)" }
"remote ports used: $((($remotes | Where-Object { $_.remote_addr -notin @('127.0.0.1','::1') }) | Select-Object -ExpandProperty remote_port -Unique | Sort-Object { [int]$_ }) -join ',')"
"connections to port 53: $(($tcp | Where-Object { $_.remote_port -eq '53' }).Count)"
"UDP endpoints opened: $($udp.Count)"
foreach ($u in $udp) { "    $($u.process) pid=$($u.pid) $($u.local)" }
"name-resolution modules seen loaded: $(if ($mods) { $mods -join ',' } else { 'none' })"
