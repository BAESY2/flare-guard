# flare-guard responder hook example (PowerShell).
#
# flare-guard pipes the alert as one JSON document to stdin and also sets
# FLARE_ALERT_* environment variables. This script appends a line to a log
# file in your profile. Use it as a starting point: send a mail, flash a
# light, write to the Windows event log...
#
# config.toml:
#   [[hooks.responder]]
#   name = "log-to-file"
#   type = "command"
#   command = "powershell"
#   args = ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "C:\\path\\to\\on-alert.ps1"]
#   min_severity = "low"
#
# Test it without waiting for an attack:  flare hooks test
#
# Keep hooks defensive: they run on your own machine, about events on your
# own machine. Never use one to reach out to, scan or retaliate against
# anyone else's system.

$raw = [Console]::In.ReadToEnd()
try { $alert = $raw | ConvertFrom-Json } catch { exit 1 }

$who = if ($alert.process) { "$($alert.process.name) (pid $($alert.process.pid))" } else { "unknown program" }
$what = if ($alert.decoy) { $alert.decoy.path } else { ($alert.paths | Select-Object -First 1) }
$line = "{0} [{1}] {2}: {3} -> {4} (response: {5})" -f $alert.time_rfc3339, $alert.severity, $alert.rule, $who, $what, $alert.action

$log = Join-Path $env:USERPROFILE "flare-alerts.log"
Add-Content -Path $log -Value $line -Encoding UTF8
exit 0
