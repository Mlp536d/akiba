# Sample the TCP connections and UDP endpoints of every spike-tor (and lyrebird)
# process, without admin rights. Writes one CSV row per distinct observation.
# Usage: pwsh -File watch-conns.ps1 -Out run/conns.csv -Seconds 3600 -IntervalMs 500
# -Names picks other processes (wildcards allowed), e.g. the app's test binaries:
# -Names 'bridges-*', lyrebird
param(
    [Parameter(Mandatory = $true)][string]$Out,
    [int]$Seconds = 3600,
    [int]$IntervalMs = 500,
    [string[]]$Names = @('spike-tor', 'lyrebird', 'ti-check')
)
# pwsh -File passes 'a,b' as one string: split it.
$Names = $Names -split ','
$PID | Out-File -FilePath "$Out.pid" -Encoding ascii
$seen = @{}
"time,pid,process,proto,local,remote_addr,remote_port,state" | Out-File -FilePath $Out -Encoding utf8
$end = (Get-Date).AddSeconds($Seconds)
$samples = 0
while ((Get-Date) -lt $end) {
    $procs = Get-Process -Name $Names -ErrorAction SilentlyContinue
    foreach ($p in $procs) {
        $rows = @()
        try {
            $rows += Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ proto = 'tcp'; local = "$($_.LocalAddress):$($_.LocalPort)"; ra = $_.RemoteAddress; rp = $_.RemotePort; st = "$($_.State)" }
            }
        } catch {}
        try {
            $rows += Get-NetUDPEndpoint -OwningProcess $p.Id -ErrorAction Stop | ForEach-Object {
                [pscustomobject]@{ proto = 'udp'; local = "$($_.LocalAddress):$($_.LocalPort)"; ra = ''; rp = ''; st = '' }
            }
        } catch {}
        # Winsock loads these name-resolution providers on the first system DNS lookup.
        try {
            $p.Modules | Where-Object { $_.ModuleName -match '^(dnsapi|rasadhlp|napinsp|pnrpnsp|nlansp_c|winrnr|wshbth|fwpuclnt)\.dll$' } | ForEach-Object {
                $rows += [pscustomobject]@{ proto = 'module'; local = $_.ModuleName; ra = ''; rp = ''; st = '' }
            }
        } catch {}
        foreach ($r in $rows) {
            $key = "$($p.Id)|$($r.proto)|$($r.local)|$($r.ra)|$($r.rp)|$($r.st)"
            if (-not $seen.ContainsKey($key)) {
                $seen[$key] = $true
                "$((Get-Date).ToString('o')),$($p.Id),$($p.ProcessName),$($r.proto),$($r.local),$($r.ra),$($r.rp),$($r.st)" | Out-File -FilePath $Out -Append -Encoding utf8
            }
        }
    }
    $samples++
    Start-Sleep -Milliseconds $IntervalMs
}
"# samples=$samples" | Out-File -FilePath $Out -Append -Encoding utf8
