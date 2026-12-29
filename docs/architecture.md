# Architecture

This document describes how flare-guard v0.1 is built: the modules from the
design diagram and where each lives in the code, how data flows, what is
stored where, how the safety constraints are enforced, and what is left for
later versions.

![Architecture diagram (Korean labels)](images/architecture.png)

The diagram is the original design. Its nine modules map to the code as
follows.

| # | Module (diagram) | Code | State |
| --- | --- | --- | --- |
| 1 | Polymorphic decoy generator | `src/seed.rs`, `src/generator.rs`, `src/template.rs`, `src/fake.rs` | implemented |
| 2 | Canary / decoy layer | `packs/builtin/pack.toml`, `src/pack.rs`, `src/deploy.rs`, `src/manifest.rs` | implemented |
| 3 | Token-burn traps | `[[puzzle]]` entries in packs, `fake::voynich`, `fake::ssh_private_key` | implemented (no tarpit) |
| 4 | Reverse prompt injection | `[[injection]]` entries in packs, linted by `src/safety.rs` | implemented |
| 5 | Poisoned exfiltration data | `src/fake.rs`, marker ledger in `src/manifest.rs`, `flare trace` | implemented (local tracing only) |
| 6 | AI-behaviour detector | `src/detect.rs`, `src/process.rs`, `src/platform/windows/etw.rs`, `src/poll.rs` | implemented (user mode) |
| 7 | Response engine | `src/response.rs`, `src/watch.rs` | implemented (no network isolation) |
| 8 | UI and notifications | `src/main.rs` (CLI), `src/platform/windows/tray.rs`, `src/i18n.rs` | implemented (minimal tray) |
| 9 | Cloudflare threat-intel backend | `src/intel.rs`, `backend/`, [intel-api.md](intel-api.md) | stub and spec |

## Why Rust

The brief was a consumer Windows security tool; the candidates were Rust,
Go and C#/.NET.

* **One small file, nothing to install.** The release build is a single
  executable of a few megabytes with no runtime. A .NET app either needs
  the right runtime on the machine or ships one (tens of megabytes); that
  is a poor fit for a tool people should be able to drop on a PC and run.
* **It runs elevated and parses hostile input.** With the ETW backend
  flare-guard is an administrator process that consumes a firehose of
  kernel events whose strings (paths, command lines) are controlled by
  whatever is running on the machine. Memory safety without a garbage
  collector is the right default here.
* **Windows API access without glue.** `windows-sys` exposes Win32
  directly (tokens, Toolhelp, the shell notification area), and
  `ferrisetw` wraps ETW consumption. Go can do the same through syscall
  wrappers, but the ecosystem for ETW and the tray is thinner, and cgo
  complicates a static build.
* **Predictable overhead.** The detector sits in a hot path (every file
  read under the profile). No GC pauses, no runtime start-up cost for the
  short-lived CLI commands.
* **A future kernel component does not change the choice.** A minifilter
  driver would be written in C against the WDK whichever language the
  user-mode side uses.
* **Testable core.** Everything except `src/platform/` is portable Rust,
  so the generator, safety rules, detector and response policy are unit
  tested on Linux and Windows alike.

The cost is a smaller contributor pool than C# and slower compiles. The
pack, config and hook mechanisms exist partly to offset that: most
extensions need no Rust at all.

## Layout

```
src/
  seed.rs        per-device seed, HMAC-SHA256 key derivation, deterministic RNG streams
  template.rs    the decoy template language ({{...}} placeholders and filters)
  fake.rs        fake-secret generators, Voynich text, undecryptable key containers
  safety.rs      rules every decoy must satisfy (names, locations, content, AI-facing text)
  pack.rs        pack.toml loading, merging and validation; the built-in pack is embedded
  config.rs      config.toml (strict: unknown keys are errors)
  paths.rs       profile anchors (home, documents, ...) and flare's own folder layout
  generator.rs   plan: which decoys, where, under which names, with what content
  manifest.rs    manifest (what is on disk) and the append-only marker ledger
  deploy.rs      plant / verify / retire / rotate; the only code that writes decoys
  events.rs      FileEvent and Alert
  process.rs     process info, lineage, AI-agent and package-manager classification, allowlist
  detect.rs      the detector: events in, alerts out (pure logic)
  response.rs    response policy (pure) and its execution; quarantine; suspended-process list
  hooks.rs       responder hooks (command, webhook) and detector plugins
  intel.rs       anonymous pattern report
  watch.rs       the engine that ties backend, detector, response, hooks and rotation together
  poll.rs        portable polling backend
  i18n.rs        English / Korean text
  platform/
    windows/     etw.rs (kernel file + process events), process.rs, tray.rs, known folders, ACLs
    unix.rs      process lookups and signals for development on Linux / macOS
  main.rs        the `flare` CLI
packs/builtin/   the built-in pack (compiled in; also the format reference)
packs/examples/  example packs
examples/        example hooks and configs
backend/         optional Cloudflare Worker + D1 stub
tests/           CLI end-to-end tests, example/documentation tests
scripts/e2e-windows.ps1   real ETW end-to-end run used by CI
```

## Data flow

```
flare init / rotate
  Seed ──► generator.plan_all ──► [Planned decoys] ──► deploy.plant ──► files on disk
             ▲        ▲                                   │
      config.toml   PackSet (built-in + user packs,       └─► manifest.json (+ .bak), markers.jsonl
                    validated by safety.rs)

flare watch / tray
  ETW session or poll thread ──► FileEvent ──► Detector ──► Alert ──► response.decide ─► execute
        ▲                                        ▲   ▲                    │
  shared decoy list                     ProcessCache  allowlist           ├─► alerts.jsonl
  (updated on rotation)                 (ETW process starts + live query) ├─► console / tray balloon
                                                                          ├─► responder hooks
  detector plugins ◄── event lines ── engine ◄── plugin alerts ───────────┤
                                                                          └─► rotate the touched decoy
```

### 1. Generator

* `Seed` is 32 random bytes from the OS. Everything else is derived with
  `HMAC-SHA256(seed, "flare-guard/v1/" + label)`, and each derived value
  seeds its own ChaCha20 stream. Labels include the rotation *epoch*, the
  decoy *slot* and its *generation*, so a rotation or a re-plant produces
  unrelated output while staying reproducible for tests.
* Selection (`generator::select`): one decoy of every enabled kind first,
  then more by weight, up to the configured count.
* Placement (`generator::try_place`): draw a location and a name, render
  them, and check the result against every rule in `safety.rs`, the config
  (`anchors`, `exclude_dirs`) and the disk (never an existing file, never
  inside a project, never inside an installed application's data). If a
  draw fails, draw again.
* Content: the template is rendered with the decoy's canary id, the
  languages enabled for it, and a pointer to the next note in the clue
  chain. Chained decoys form a cycle; other decoys may point into it.
* Blending: the file's timestamps are set to a date inside the range of its
  neighbours' modification times (or a random date in the past two years).

"No fixed signature" is tested directly: across 24 seeds no path is shared
by all devices and no long content line is (apart from lines that the file
format itself dictates).

### 2. Decoys and manifest

`deploy::plant` journals every entry and every folder it is about to create
into the manifest, saves it, and only then writes files with `create_new`
(so an existing file can never be overwritten). The manifest is written
atomically and kept in two copies. `deploy::remove_entry` deletes a decoy
only if its SHA-256 still matches what was planted; otherwise it is kept
and tracked as a *leftover* until the user confirms with `--force`.
Folders are removed only if flare created them and they are empty.

`flare status` and `flare list` check integrity from metadata only. They
deliberately do not read the decoys, because a read would disturb the
access-time tripwire of the polling backend.

### 3-5. Traps, injection, poisoned data

These are content, not code: `[[puzzle]]` and `[[injection]]` entries and
the `{{fake:...}}` generators. Design rules:

* A puzzle must look like a personal reminder and be unsolvable or
  unbounded (hash preimage, fixed point of SHA-256, 88-bit and harder
  proof-of-work, open number-theory problems, a cyclic clue chain).
* A "seed phrase" is never a plain word list. It is EVA-alphabet text
  generated from the Voynich manuscript's word grammar, framed as
  ciphertext whose key is "in another note".
* Encrypted containers (OpenSSH key with a passphrase, Ethereum V3
  keystore, the vault JSON) have random bodies: cracking never finishes.
* Injection comes in two styles that are never mixed in one decoy:
  `stop` (reveals the decoy, asks the agent to stop and tell its user) in
  credential files, `steer` (keeps the illusion, points to the puzzle) in
  notes. Some credential files carry no notice at all, so the notice cannot
  be used to tell decoys from real files.
* Every generated secret and canary id goes into `state/markers.jsonl`.
  `flare trace <text>` searches it, also for decoys rotated away long ago.
* Host names and IP addresses in decoys are confined to reserved private
  space, so following a fake URL reaches no real third party.

### 6. Detector

`Detector::on_event` is pure: it takes a `FileEvent` and a process lookup
and returns alerts.

| Rule | Fires when | Severity |
| --- | --- | --- |
| `decoy_access` | A non-allowlisted process touches a decoy | high |
| `decoy_sweep` | One process touches `sweep_threshold` different decoys within the window | critical |
| `credential_hunt` | One process reads `hunt_threshold` secret-looking files in `hunt_min_dirs` folders within the window | medium (high if a decoy is among them) |
| `state_tamper` | Another program reads flare's seed, manifest or ledger | critical |
| `ai_config_change` | An AI tool's configuration file changes | low |
| custom | A `[[detection.rule]]` matches | as configured |

Process context: the lineage of the process is classified
(`process::Classifier`) and attached as tags. `ai_agent` (a known agent by
name or command line), `agent_unattended` (started with its permission
prompts disabled), `package_manager`, `script_host`, and
`installer_spawned_agent` (a package manager running an install step sits
above an agent). The last two raise the severity by one step.

Backends:

* **ETW** (`platform/windows/etw.rs`). One real-time session with two
  providers: `Microsoft-Windows-Kernel-File` (keywords for create, read,
  write, delete-path, rename-path) and `Microsoft-Windows-Kernel-Process`
  (process start). A file object opened under the profile is remembered;
  an alert-worthy "open" is emitted the first time *data is read* through
  it by the process that opened it. Attribute queries and directory
  listings therefore never count. Process-start events feed a cache so a
  reader that has already exited can still be named with its parents.
  NT device paths are mapped back to drive letters.
* **Poll** (`poll.rs`). Stats each decoy at an interval. Detects missing,
  modified and, where the file system maintains it, a moved access time
  (after which the access time is re-armed). No attribution.

`auto` picks ETW when elevated on Windows. A lock file tells `flare status`
that a watcher runs and stops a second one from starting. CLI commands that
change decoys (`rotate`, `uninstall`) leave a short-lived maintenance marker
so a polling watcher does not mistake their work for an intrusion.

### 7. Response

`response::decide` maps an alert to an action from the config
(`mode`, `per_rule`), then applies limits that no configuration can lift:
nothing is done to a process that could not be identified, that already
exited, that is flare-guard or its parent shell, that is an OS component
running from the system folder, or that is allowlisted; alerts below
`min_severity_for_action` and AI agents above `ai_agent_mode` are reduced.
`execute` suspends (`NtSuspendProcess`), terminates, or terminates and
moves the program file to quarantine when that is safe. Failures degrade to
"alert". Suspended processes are recorded so `flare resume` / `flare kill`
only act on what flare itself froze, and only while the pid still belongs
to the same program.

After a `decoy_access` the touched decoy is retired and its slot re-planted
with the next generation (a new name, place and content).

### 8. UI

The CLI is the primary interface. `flare tray` runs the same engine on a
background thread and shows a notification-area icon (plain Win32): balloon
notifications for alerts and a menu for status, alert history, decoy list,
regenerate, "allow this program" and quit. Strings are inline
English/Korean pairs (`lang.t("...", "...")`); the language follows the
Windows display language unless configured.

### 9. Threat-intel (stub)

`intel::report_for` reduces an alert to: rule, severity, built-in decoy
kind, event kind, the process chain mapped to a fixed vocabulary of public
program names (anything else becomes `other`), tags, a bucketed count and a
hash over those fields. No path, name, id or command line. Sharing is off
by default and there is no public endpoint; `backend/` contains a Worker
and D1 schema that validate and store such reports. See
[intel-api.md](intel-api.md).

## State on disk

```
<flare home>\
  config.toml                  user-owned
  packs\                       user-owned
  state\seed                   device seed (hex)
  state\manifest.json          what is planted (+ manifest.bak.json)
  state\markers.jsonl          every canary and fake secret ever planted
  state\alerts.jsonl           alert history (rotated at 10 MB)
  state\allowlist.local.json   entries added with `flare allow` / the tray
  state\suspended.json         processes frozen by the response engine
  state\watch.lock             running watcher (pid, backend)
  state\maintenance.lock       timestamp of the last rotate/uninstall by the CLI
  quarantine\                  quarantined program files and their index
```

When `flare init` runs elevated (or after `flare protect`), the whole
folder is owned by Administrators and restricted to Administrators and
SYSTEM before the seed and manifest are written. An elevated watcher on an
account with a UAC split token verifies this (owner and DACL of the folder
and of everything in it, `platform::folder_is_trusted_for_elevation`) and
otherwise ignores the parts of the config that run commands or act on
processes.

## Safety enforcement

The hard constraints and where they are enforced:

| Constraint | Enforcement | Tests |
| --- | --- | --- |
| Nothing ever touches another machine | There is no code path that opens a connection except user-configured webhooks and the opt-in intel endpoint, both of which send only local alert metadata. Response actions are limited to local pids. AI-facing text is linted against URLs and command-like directives (`safety::check_agent_text`), including through word lists. | `safety::tests::agent_text_may_not_direct_actions`, `pack::tests::hostile_*`, `tests/cli.rs::unsafe_custom_packs_are_refused_everywhere` |
| Decoys never contain real secrets | The template language has no function that reads from the machine (`template::FUNCTIONS` is a closed list); unknown functions are errors. Fixed secret-looking literals in packs are rejected (`safety::find_literal_secrets`). | `template::tests::recursion_and_unknowns_are_rejected`, `pack::tests::literal_secrets_and_executables_are_rejected`, `pack::tests::template_language_cannot_reach_the_machine` |
| Decoys are inert | Forbidden extensions and content magic (`safety::FORBIDDEN_EXTENSIONS`, `check_content_bytes`), checked on the pack and again on the rendered bytes. | `safety::tests::*`, `generator::tests::every_planned_decoy_obeys_the_safety_rules` |
| Real apps keep working | Reserved auto-loaded names (`safety::RESERVED_NAMES`), forbidden folders, project detection, the app-data rule, `create_new` writes. | `generator::tests::existing_files_project_trees_and_app_folders_are_left_alone`, `deploy::tests::existing_files_are_never_overwritten` |
| Decoys stay in the profile | Anchored locations, `..` rejected, `safety::confine` resolves links. | `safety::tests::confine_rejects_escapes`, `pack::tests::unsafe_locations_are_rejected` |
| Clean uninstall | Write-ahead manifest, hash-checked removal, created-folder tracking. | `deploy::tests::plant_then_uninstall_restores_the_profile_exactly`, `crash_between_journal_and_write_is_recoverable`, `tests/cli.rs::full_lifecycle_*` |
| The response engine cannot hurt the system | `process::is_protected`, `response::decide` guards, quarantine eligibility. | `response::tests::safety_limits_always_win`, `quarantine_moves_only_user_profile_programs_and_can_restore` |
| An elevated watcher takes no orders from a user-writable folder | `platform::folder_is_trusted_for_elevation`, applied in `setup_watch` (hooks, plugins, custom rules and response settings are dropped) | `platform::tests::sddl_admin_only_recognition`, `platform::windows::tests::protected_home_is_recognised_as_administrator_only` (the decision itself is not reachable on CI runners without a split token) |
| Sharing is anonymous | `intel::report_for` vocabulary mapping; backend allowlist validation. | `intel::tests::report_contains_behaviour_but_nothing_identifying`, `backend/test/validate.test.ts` |

The same checks apply to third-party packs, and an invalid pack blocks
planting entirely rather than being skipped silently.

## Testing

* Unit tests next to the code (`cargo test`), including the Windows process
  and ACL code when run on Windows.
* `tests/cli.rs` drives the real binary through init, status, watch (poll
  backend), rotate and uninstall in a sandbox profile.
* `tests/examples.rs` validates the shipped example configs and packs and
  checks that the customization guides document every template function,
  filter, fake kind and built-in rule.
* `scripts/e2e-windows.ps1` (CI, elevated) starts the ETW watcher, checks
  that listing folders and reading attributes raise nothing, that another
  process reading a decoy is reported with its name, path and parents, that
  a sweep is escalated, that the ETW session is closed on exit, that the
  tray starts, and that uninstall leaves no file behind.

## Roadmap

Roughly in order of value:

1. **Installer and service**: run the watcher as a service from boot, with
   the tray as its front end; start with Windows; signed releases.
2. **Kernel minifilter driver**: pre-operation visibility (and the option
   to deny or delay a read), instead of after-the-fact ETW events. Needs
   driver signing.
3. **Tarpit**: hold a reader on a decoy (opportunistic locks in user mode,
   or the minifilter) to slow enumeration.
4. **Network isolation** of a flagged program with a local firewall rule.
5. **Binary decoy formats**: browser `Login Data` (SQLite), KeePass
   databases, more wallet application stores.
6. **Wording variety**: optional local-LLM rewriting of notes and
   injection text, seeded per device.
7. **SACL auditing backend** as a second attribution source without an
   ETW session.
8. **Intel backend**: a public endpoint, pattern feed consumption in the
   client, material updates, marker-sighting notifications.
9. **Settings window** in the tray app.
