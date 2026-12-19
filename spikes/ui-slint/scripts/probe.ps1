# Steps 5 to 7 in the real window: runs `spike-ui probe`, which drives the window
# with synthetic events, then reads the window through UI Automation (what
# Narrator uses), tries to shrink it below its minimum width, checks that the
# process has no network endpoint, and reads the system clipboard.
# The clipboard is used only if it answers: the user's text is saved first and
# put back at the end.
# Run from spikes/ui-slint after `cargo build --release`, in PowerShell 7.
param([string]$Out = "../../docs/spikes/interface", [int]$HoldSecs = 15)
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
Add-Type -AssemblyName UIAutomationClient
Add-Type -AssemblyName UIAutomationTypes
$A = [System.Windows.Automation.AutomationElement]
$exe = (Resolve-Path "target/release/spike-ui.exe").Path
$log = Join-Path $env:TEMP "spike-ui-probe.txt"

# Is the clipboard reachable from this session? Write a marker and read it back.
$saved = Get-Clipboard -Raw
$marker = "spike-ui-marker-" + [guid]::NewGuid()
Set-Clipboard -Value $marker
$clipboardOk = (Get-Clipboard -Raw) -eq $marker
"CLIPBOARD reachable=$clipboardOk"
if ($clipboardOk) {
    # Text for the paste test: accents, Japanese and markup, built from code points.
    $e = [char]0xE9; $n = [char]0xF1
    $jp = "$([char]0x65E5)$([char]0x672C)$([char]0x8A9E)"
    Set-Clipboard -Value "coll$e : <b>x</b> $e $n $jp"
}

$p = Start-Process -FilePath $exe -ArgumentList "probe", "--hold-secs", $HoldSecs, "--out", $Out `
    -RedirectStandardOutput $log -PassThru -NoNewWindow
$deadline = (Get-Date).AddSeconds(60)
while (-not (Select-String -Path $log -Pattern "^HOLD" -Quiet -ErrorAction SilentlyContinue)) {
    if ((Get-Date) -gt $deadline -or $p.HasExited) { throw "probe did not reach HOLD" }
    Start-Sleep -Milliseconds 200
}

# UI Automation tree of the main window.
$cond = New-Object System.Windows.Automation.PropertyCondition($A::ProcessIdProperty, $p.Id)
$windows = $A::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
$main = $windows | Where-Object { $_.Current.Name -like "Akiba (spike)*" } | Select-Object -First 1
"UIA window name=`"$($main.Current.Name)`""
$all = $main.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
$byType = $all | Group-Object { $_.Current.ControlType.ProgrammaticName } | Sort-Object Name
foreach ($g in $byType) { "UIA count $($g.Name)=$($g.Count)" }
$buttons = $all | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Button }
foreach ($b in $buttons) {
    $patterns = ($b.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName -replace "PatternIdentifiers.Pattern", "" }) -join ","
    "UIA button name=`"$($b.Current.Name)`" focusable=$($b.Current.IsKeyboardFocusable) patterns=$patterns"
}
$items = $all | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::ListItem }
"UIA list items realized=$($items.Count)"
$items | Select-Object -First 3 | ForEach-Object { "UIA list item name=`"$($_.Current.Name)`"" }
$lists = $all | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::List }
foreach ($l in $lists) { "UIA list name=`"$($l.Current.Name)`"" }
$edits = $all | Where-Object { $_.Current.ControlType -eq [System.Windows.Automation.ControlType]::Edit }
foreach ($t in $edits) { "UIA edit name=`"$($t.Current.Name)`"" }

# The mode button, activated as a screen reader would (Invoke pattern).
$mode = $buttons | Where-Object { $_.Current.Name -like "Message mode*" } | Select-Object -First 1
"UIA mode before=`"$($mode.Current.Name)`""
$mode.GetCurrentPattern([System.Windows.Automation.InvokePattern]::Pattern).Invoke()
Start-Sleep -Milliseconds 700
"UIA mode after_invoke=`"$($mode.Current.Name)`""

# About window (open again by the probe): every element and its UIA patterns.
# Nothing is invoked here: a working link would start the browser outside Tor.
$about = $windows | Where-Object { $_.Current.Name -eq "About Akiba" } | Select-Object -First 1
if (-not $about) {
    $windows = $A::RootElement.FindAll([System.Windows.Automation.TreeScope]::Children, $cond)
    $about = $windows | Where-Object { $_.Current.Name -eq "About Akiba" } | Select-Object -First 1
}
"UIA about window found=$([bool]$about)"
if ($about) {
    $aboutAll = $about.FindAll([System.Windows.Automation.TreeScope]::Descendants, [System.Windows.Automation.Condition]::TrueCondition)
    foreach ($el in $aboutAll) {
        $patterns = ($el.GetSupportedPatterns() | ForEach-Object { $_.ProgrammaticName -replace "PatternIdentifiers.Pattern", "" }) -join ","
        "UIA about element type=$($el.Current.ControlType.ProgrammaticName) name=`"$($el.Current.Name)`" focusable=$($el.Current.IsKeyboardFocusable) patterns=$patterns"
    }
}

# Shrink the window from outside to 400 px wide; Windows applies the minimum
# size the window declares.
$transform = $main.GetCurrentPattern([System.Windows.Automation.TransformPattern]::Pattern)
$r0 = $main.Current.BoundingRectangle
$transform.Resize(400, $r0.Height)
Start-Sleep -Milliseconds 700
$r1 = $main.Current.BoundingRectangle
"RESIZE requested_outer_width=400 before=$($r0.Width) after=$($r1.Width)"
$transform.Resize($r0.Width, $r0.Height)

# Network endpoints owned by the process: none expected.
$tcp = @(Get-NetTCPConnection -OwningProcess $p.Id -ErrorAction SilentlyContinue).Count
$udp = @(Get-NetUDPEndpoint -OwningProcess $p.Id -ErrorAction SilentlyContinue).Count
"NET tcp=$tcp udp=$udp"

$p.WaitForExit()
Get-Content $log -Encoding utf8
if ($clipboardOk) {
    "CLIPBOARD after=`"$(Get-Clipboard -Raw)`""
    if ($null -ne $saved) { Set-Clipboard -Value $saved }
}
