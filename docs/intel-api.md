# Anonymous threat-intel API (optional, stub in v0.1)

flare-guard can, if the user turns it on, share *behaviour patterns* of the
attacks it catches so that other users could be warned about new
techniques. In v0.1 this is a specification, a client-side report builder
and a backend stub. **There is no public endpoint and sharing is off by
default.**

```toml
[intel]
enabled = false          # default
endpoint = ""            # https://... of a backend you (or your community) run
```

`flare intel preview` prints exactly what would be sent for recent alerts,
whether or not sharing is enabled.

## Privacy rules

1. No file names, paths, contents, user names, host names, command lines,
   canary ids or fake secrets ever leave the machine.
2. No device or installation identifier is sent. The backend stores no IP
   address.
3. Process names are mapped to a fixed public vocabulary (AI agents,
   package managers, script hosts, common system programs); anything else
   becomes `other`.
4. Names chosen by users (custom rule names, decoy kinds from third-party
   packs) are collapsed to `custom`.
5. The backend accepts an allowlist of fields and values and rejects
   everything else, so a modified client cannot upload free text.
6. The feed only publishes patterns that were reported several times.

## `POST /v1/patterns`

Request body (`application/json`, at most 4 KiB):

```json
{
  "schema": 1,
  "client": "flare-guard/0.1.0",
  "os": "windows",
  "rule": "decoy_access",
  "severity": "critical",
  "decoy_kind": "ssh_key",
  "event": "open",
  "chain": ["claude", "node", "npm", "other"],
  "tags": ["ai_agent", "package_manager"],
  "count_bucket": "2-4",
  "pattern_hash": "<sha256 hex>"
}
```

| Field | Values |
| --- | --- |
| `schema` | `1` |
| `client` | `flare-guard/<version>` |
| `os` | `windows`, `linux`, `macos` |
| `rule` | `decoy_access`, `decoy_sweep`, `credential_hunt`, `state_tamper`, `ai_config_change`, `custom` |
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `decoy_kind` | a built-in decoy kind, `custom`, or `null` |
| `event` | `open`, `write`, `delete`, `rename`, `access`, `modified`, `missing`, or `null` |
| `chain` | up to 8 public program names, the process first, then its parents |
| `tags` | `ai_agent`, `agent_unattended`, `package_manager`, `script_host`, `installer_spawned_agent`, `tamper`, `unattributed` |
| `count_bucket` | `1`, `2-4`, `5-19`, `20+` |
| `pattern_hash` | SHA-256 of `rule|decoy_kind|chain joined by ">"|sorted tags joined by ","` |

The backend recomputes `pattern_hash` and rejects a mismatch. Responses:
`202 {"ok":true}`, `400 {"error":"..."}`, `413`.

## `GET /v1/patterns?days=7`

Patterns last seen within `days` (1-90) that were reported at least
`MIN_REPORTS_TO_PUBLISH` times (default 3):

```json
{
  "schema": 1,
  "days": 7,
  "min_reports": 3,
  "patterns": [
    {
      "pattern_hash": "...", "rule": "decoy_access", "decoy_kind": "ssh_key", "event": "open",
      "chain": ["claude", "node", "npm", "other"], "tags": ["ai_agent", "package_manager"],
      "max_severity": "critical", "first_day": "2026-12-20", "last_day": "2026-12-29", "reports": 17
    }
  ]
}
```

The v0.1 client does not consume this feed yet.

## `GET /v1/materials` (not implemented)

Reserved for distributing new injection wording and puzzle templates as
packs. Materials would be validated by the same pack safety rules as any
third-party pack and re-mixed with the device seed, so the server never
decides what an individual device looks like. Returns `501` in v0.1.

## Leak tracking (not implemented)

The diagram's "notify when a decoy's watermark is used elsewhere" needs an
outside signal (a breach-monitoring source or honeytoken callbacks) and is
out of scope for v0.1. Locally, `flare trace <text>` answers whether a
string you found came from one of your decoys.

## Running the backend stub

See [`backend/README.md`](../backend/README.md). The stub is a Cloudflare
Worker with a D1 database; its validation logic has unit tests and is
type-checked in CI. It has not been deployed or load-tested, and it has no
rate limiting of its own (put Cloudflare rate-limiting rules in front of
it).
