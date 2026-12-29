# End-to-end test on real Windows with the ETW backend (needs an elevated
# shell; GitHub's windows runners are elevated).
#
#   pwsh scripts/e2e-windows.ps1 [-Flare target\release\flare.exe]
#
# Everything happens inside a sandbox profile under the temp folder; the real
# user profile is never touched.

param(
    [string]$Flare = "target\release\flare.exe"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$exe = (Resolve-Path $Flare).Path
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { $env:TEMP }
$root = Join-Path $base ("flare-e2e-" + [Guid]::NewGuid().ToString("N").Substring(0, 8))
$fhome = Join-Path $root "home"
$prof = Join-Path $root "profile"
New-Item -ItemType Directory -Force -Path $prof | Out-Null
$env:FLARE_GUARD_LANG = "en"

function Invoke-Flare {
    $out = & $exe --home $fhome @args
    if ($LASTEXITCODE -ne 0) { throw "flare $args failed with exit code $LASTEXITCODE`n$out" }
    return $out
}
function Get-Decoys { return (Invoke-Flare list --json | Out-String | ConvertFrom-Json) }
function Get-Alerts {
    $lines = Invoke-Flare alerts --tail 200 --json
    if (-not $lines) { return @() }
    return @($lines | Where-Object { $_ } | ForEach-Object { $_ | ConvertFrom-Json })
}
function Assert($cond, [string]$msg) {
    if (-not $cond) {
        Write-Host "---- watch stdout ----"; Get-Content (Join-Path $root "watch.out") -ErrorAction SilentlyContinue
        Write-Host "---- watch stderr ----"; Get-Content (Join-Path $root "watch.err") -ErrorAction SilentlyContinue
        throw "ASSERTION FAILED: $msg"
    }
    Write-Host "ok: $msg"
}

Write-Host "== init =="
Invoke-Flare init --seed ci-e2e --root $prof | Write-Host
Invoke-Flare doctor | Write-Host
$decoys = Get-Decoys
Assert ($decoys.Count -eq 14) "14 decoys planted"
$status = Invoke-Flare status --json | Out-String | ConvertFrom-Json
Assert ($status.intact -eq 14) "all decoys intact"
Assert ($status.state_protected -eq $true) "state folder restricted to administrators"

Write-Host "== watch (etw) =="
$watch = Start-Process -FilePath $exe -ArgumentList @("--home", "`"$fhome`"", "watch", "--backend", "etw", "--duration", "45", "--json") `
    -RedirectStandardOutput (Join-Path $root "watch.out") -RedirectStandardError (Join-Path $root "watch.err") -PassThru -NoNewWindow
$null = $watch.Handle   # keep the handle so the exit code can be read later
$up = $false
for ($i = 0; $i -lt 80; $i++) {
    $st = Invoke-Flare status --json | Out-String | ConvertFrom-Json
    if ($st.watcher) { $up = $true; break }
    if ($watch.HasExited) { break }
    Start-Sleep -Milliseconds 250
}
Assert $up "watcher is running"
Assert ($st.watcher.backend -eq "etw") "watcher uses the etw backend"
Start-Sleep -Seconds 4   # let the ETW session start delivering events

Write-Host "== things that must NOT alert =="
$victim = @($decoys | Where-Object { $_.kind -eq "env_file" })[0].path
cmd /c dir /s "$prof" | Out-Null                 # listing folders
Get-Item -LiteralPath $victim | Out-Null         # reading attributes only
Invoke-Flare list | Out-Null                     # flare's own commands
Start-Sleep -Seconds 4
Assert (@(Get-Alerts).Count -eq 0) "listing folders and reading attributes raises no alert"

Write-Host "== another process reads a decoy =="
cmd /c type "$victim" | Out-Null
$alerts = @()
for ($i = 0; $i -lt 40; $i++) {
    $alerts = @(Get-Alerts)
    if ($alerts.Count -ge 1) { break }
    Start-Sleep -Milliseconds 500
}
Assert ($alerts.Count -eq 1) "exactly one alert for one read (got $($alerts.Count))"
$a = $alerts[0]
Assert ($a.rule -eq "decoy_access") "rule is decoy_access"
Assert ($a.severity -eq "high") "severity is high"
Assert ($a.event -eq "open") "event is open"
Assert ($a.decoy.path -eq $victim) "alert names the decoy that was read"
Assert ($a.process.name -ieq "cmd.exe") "alert names the reading process (got '$($a.process.name)')"
Assert ($a.process.exe -like "*\System32\cmd.exe") "alert has the full program path (got '$($a.process.exe)')"
Assert (@($a.chain).Count -ge 1) "alert has the parent process chain"
Assert (-not (Test-Path -LiteralPath $victim)) "the touched decoy was moved away"
$decoys = Get-Decoys
Assert ($decoys.Count -eq 14) "the touched decoy was re-planted elsewhere"

Write-Host "== one process sweeps several decoys =="
$targets = @($decoys | Where-Object { $_.kind -in @("password_note", "seed_note", "aws_credentials", "api_notes") } | Select-Object -First 3)
Assert ($targets.Count -eq 3) "three text decoys available"
$script = Join-Path $root "sweep.cmd"
$lines = @("@echo off") + ($targets | ForEach-Object { "type `"$($_.path)`" > NUL" })
Set-Content -LiteralPath $script -Value $lines -Encoding Ascii
cmd /c "$script"
$sweep = $null
for ($i = 0; $i -lt 40; $i++) {
    $sweep = @(Get-Alerts | Where-Object { $_.rule -eq "decoy_sweep" })
    if ($sweep.Count -ge 1) { break }
    Start-Sleep -Milliseconds 500
}
Assert ($sweep.Count -eq 1) "decoy_sweep raised once"
Assert ($sweep[0].severity -eq "critical") "sweep is critical"
Assert ($sweep[0].count -ge 3) "sweep counted three decoys"
Assert (@(Get-Alerts | Where-Object { $_.rule -eq "decoy_access" }).Count -eq 4) "four decoy_access alerts in total"

Write-Host "== the watcher stops cleanly when its time is up =="
Assert ($watch.WaitForExit(120000)) "watcher exited"
Assert ($watch.ExitCode -eq 0) "watcher exit code is 0 (got $($watch.ExitCode))"
$st = Invoke-Flare status --json | Out-String | ConvertFrom-Json
Assert (-not $st.watcher) "no watcher is reported once it has exited"
$sessions = (logman query -ets | Out-String)
Assert ($sessions -notmatch "flare-guard") "the ETW session was closed"

Write-Host "== response: suspend the reading process, then let the user decide =="
Set-Content -LiteralPath (Join-Path $fhome "config.toml") -Value "[response]`nmode = `"suspend`"`n" -Encoding Ascii
Invoke-Flare config check | Write-Host
$watch2 = Start-Process -FilePath $exe -ArgumentList @("--home", "`"$fhome`"", "watch", "--backend", "etw", "--duration", "30", "--json") `
    -RedirectStandardOutput (Join-Path $root "watch.out") -RedirectStandardError (Join-Path $root "watch.err") -PassThru -NoNewWindow
$null = $watch2.Handle
$up = $false
for ($i = 0; $i -lt 80; $i++) {
    $st = Invoke-Flare status --json | Out-String | ConvertFrom-Json
    if ($st.watcher) { $up = $true; break }
    Start-Sleep -Milliseconds 250
}
Assert $up "second watcher is running"
Start-Sleep -Seconds 4
$target = @(Get-Decoys | Where-Object { $_.kind -in @("password_note", "seed_note", "api_notes") })[0].path
# a program that reads a decoy and then keeps running
$reader = Start-Process -FilePath "cmd.exe" -ArgumentList @("/c", "type `"$target`" > NUL & ping -n 25 127.0.0.1 > NUL") -PassThru -NoNewWindow
$null = $reader.Handle
$frozen = @()
for ($i = 0; $i -lt 40; $i++) {
    $frozen = @(Get-Alerts | Where-Object { $_.action -eq "suspend" })
    if ($frozen.Count -ge 1) { break }
    Start-Sleep -Milliseconds 500
}
Assert ($frozen.Count -eq 1) "the reading process was suspended"
Assert ($frozen[0].process.pid -eq $reader.Id) "the suspended process is the one that read the decoy"
Assert (-not $reader.HasExited) "a suspended process is still there, waiting for a decision"
Invoke-Flare kill $reader.Id | Write-Host
Assert ($reader.WaitForExit(15000)) "flare kill terminated the suspended process"
Get-Process -Name ping -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
$refused = & $exe --home $fhome kill $PID 2>&1
Assert ($LASTEXITCODE -ne 0) "flare kill refuses a process it did not suspend"
Assert ($watch2.WaitForExit(120000)) "second watcher exited"
Remove-Item -LiteralPath (Join-Path $fhome "config.toml")

Write-Host "== tray smoke test =="
$tray = Start-Process -FilePath $exe -ArgumentList @("--home", "`"$fhome`"", "tray", "--backend", "poll") -PassThru -NoNewWindow `
    -RedirectStandardOutput (Join-Path $root "tray.out") -RedirectStandardError (Join-Path $root "tray.err")
Start-Sleep -Seconds 6
$alive = -not $tray.HasExited
if (-not $alive) { Get-Content (Join-Path $root "tray.err") -ErrorAction SilentlyContinue }
Assert $alive "tray process stays up with its message loop"
Stop-Process -Id $tray.Id -Force
$tray.WaitForExit()

Write-Host "== rotate and uninstall =="
Invoke-Flare rotate | Write-Host
Assert ((Get-Decoys).Count -eq 14) "rotation planted a fresh set"
Invoke-Flare trace $a.decoy.canary | Write-Host
Invoke-Flare uninstall | Write-Host
$left = @(Get-ChildItem -LiteralPath $prof -Recurse -File -Force | ForEach-Object { $_.FullName })
Assert ($left.Count -eq 0) "uninstall left no file behind (found: $($left -join ', '))"
Assert (-not (Test-Path (Join-Path $fhome "state"))) "state folder removed"

if ($env:CI) {
    # Only on CI, where the profile is disposable: plant into the real user
    # profile (known folders, existing .ssh/.aws, installed applications) and
    # check that uninstall restores it exactly.
    Write-Host "== real profile round trip (CI only) =="
    function Get-ProfileFiles {
        $dirs = @($env:USERPROFILE, (Join-Path $env:USERPROFILE ".ssh"), (Join-Path $env:USERPROFILE ".aws"),
            [Environment]::GetFolderPath("MyDocuments"), [Environment]::GetFolderPath("Desktop"), (Join-Path $env:USERPROFILE "Downloads"))
        $all = @()
        foreach ($d in $dirs) {
            if (Test-Path -LiteralPath $d) {
                $all += @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
            }
        }
        return @($all | Sort-Object -Unique)
    }
    $fhome = Join-Path $root "home-real"
    $before = Get-ProfileFiles
    Invoke-Flare init --seed ci-real-profile | Write-Host
    $real = Get-Decoys
    Assert ($real.Count -ge 10) "decoys planted in the real profile ($($real.Count))"
    $outside = @($real | Where-Object { -not $_.path.StartsWith($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.path })
    Assert ($outside.Count -eq 0) "every decoy is inside the user profile (outside: $($outside -join ', '))"
    $clobbered = @($real | Where-Object { $before -contains $_.path } | ForEach-Object { $_.path })
    Assert ($clobbered.Count -eq 0) "no decoy replaced an existing file"
    Invoke-Flare uninstall --purge | Write-Host
    $after = Get-ProfileFiles
    $diff = @(Compare-Object -ReferenceObject $before -DifferenceObject $after | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" })
    Assert ($diff.Count -eq 0) "the real profile is exactly as before ($($diff -join '; '))"
}

Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "E2E PASSED"
