# Step 3: title crops and measurements at 100, 125 and 150 % (simulated with
# SLINT_SCALE_FACTOR), with the fixed sizes and with the snapped sizes.
# Run from spikes/ui-slint after `cargo build --release`.
param([string]$Out = "../../docs/spikes/interface")
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
$exe = "target/release/spike-ui.exe"
foreach ($scale in "1", "1.25", "1.5") {
    foreach ($rule in "fixed", "snapped") {
        $env:SLINT_SCALE_FACTOR = $scale
        & $exe capture --out $Out --rule $rule
    }
}
Remove-Item Env:SLINT_SCALE_FACTOR
