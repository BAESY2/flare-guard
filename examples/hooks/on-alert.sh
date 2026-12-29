#!/bin/sh
# flare-guard responder hook example (POSIX shell, for development on
# Linux/macOS). The alert JSON arrives on stdin; a summary is in FLARE_ALERT_*.
#
#   [[hooks.responder]]
#   name = "log-to-file"
#   type = "command"
#   command = "sh"
#   args = ["/path/to/on-alert.sh"]

cat > /dev/null   # the full JSON, if you need it
echo "$(date -u +%FT%TZ) [$FLARE_ALERT_SEVERITY] $FLARE_ALERT_RULE: $FLARE_ALERT_PROCESS (pid $FLARE_ALERT_PID) -> $FLARE_ALERT_DECOY (response: $FLARE_ALERT_ACTION)" >> "$HOME/flare-alerts.log"
