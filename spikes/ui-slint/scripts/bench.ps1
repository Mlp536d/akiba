# Step 4: startup time, memory and frame times while scrolling, with N messages.
# Also measures, from outside, the time from process creation to the first frame.
# Run from spikes/ui-slint after `cargo build --release`.
param([int]$Runs = 3, [int[]]$Messages = @(10000), [int]$ScrollSecs = 10)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$exe = (Resolve-Path "target/release/spike-ui.exe").Path
$log = Join-Path $env:TEMP "spike-ui-bench.txt"
foreach ($n in $Messages) {
    for ($i = 1; $i -le $Runs; $i++) {
        $p = Start-Process -FilePath $exe -ArgumentList "bench", "--messages", $n, "--scroll-secs", $ScrollSecs `
            -RedirectStandardOutput $log -PassThru -NoNewWindow
        $start = [DateTimeOffset]::new($p.StartTime).ToUnixTimeMilliseconds()
        $p.WaitForExit()
        $out = Get-Content $log
        $first = ($out | Select-String "first_frame_unix_ms=(\d+)").Matches[0].Groups[1].Value
        "RUN $i messages=$n process_start_to_first_frame_ms=$([int64]$first - $start)"
        $out
    }
}
