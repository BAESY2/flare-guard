# Example hooks

| File | What it shows |
| --- | --- |
| `on-alert.ps1` | Responder hook (Windows): append each alert to a log file. |
| `on-alert.sh` | The same for Linux/macOS development. |
| `detector_offhours.py` | Detector plugin: off-hours reads and bulk document collection. |

See [docs/customize.md](../../docs/customize.md) (한국어: [docs/customize.ko.md](../../docs/customize.ko.md))
for the formats and step-by-step instructions. Test responders with `flare hooks test`.
