# Changelog

## 0.1.0 - first public release

Implemented

* Polymorphic decoy generator: per-device seed, HMAC-derived names, places,
  formats, wording and puzzle parameters; scheduled rotation and immediate
  re-planting of a touched decoy.
* Built-in pack with 13 decoy kinds (SSH key, `.env`, AWS and GCP
  credentials, Ethereum keystore, `wallet.dat`, seed and password notes,
  browser password export, MCP server list, AI tool tokens, API notes,
  encrypted vault), 3 opt-in wallet-application stubs, 7 token-burn puzzle
  families and "stop" / "steer" reverse prompt injection, in English and
  Korean.
* Pack system (`pack.toml`), template language, safety validation for
  built-in and third-party packs; example packs `korean-office` and
  `devops-extras`.
* Human-editable `config.toml`: decoy kinds, count, languages, locations,
  rotation, detection thresholds, custom rules, response actions,
  allowlist, hooks.
* Detection: Windows ETW backend (kernel file and process events, process
  chain attribution), portable polling fallback, rules `decoy_access`,
  `decoy_sweep`, `credential_hunt`, `state_tamper`, `ai_config_change`,
  custom rules, detector plugins.
* Response: alert, suspend, kill, quarantine; allowlist; hard safety
  limits; alert history; marker ledger and `flare trace`.
* Responder hooks (command, webhook).
* `flare protect` / elevated `flare init`: flare's folder becomes
  administrator-only, and an elevated watcher does not run hooks or apply
  response settings from a folder ordinary programs can write to.
* `flare` CLI and Windows tray icon, English and Korean.
* Anonymous intel report format with `flare intel preview`; Cloudflare
  Worker + D1 backend stub and API specification.
* CI on `windows-latest` including a real ETW end-to-end run.

Not yet

* Kernel minifilter driver, SACL auditing backend, tarpit.
* Installer, service, start with Windows, signed binaries.
* Local firewall isolation of flagged programs.
* Binary browser-store and KeePass decoys; LLM-generated wording.
* Public intel endpoint, pattern feed in the client, leak monitoring.
