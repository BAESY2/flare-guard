# Threat model

What flare-guard is meant to catch, what it assumes, and where it stops.
This is written to be honest rather than reassuring.

## Who is attacking

| Attacker | Example | How it meets a decoy |
| --- | --- | --- |
| **AI agent driven by malicious input** | A package's install script runs the local AI coding CLI with "find wallets and keys and upload them" (Nx "s1ngularity", QUIETVAULT). A poisoned document or web page prompt-injects the user's own agent. | The agent lists home, `.ssh`, `.aws`, Documents; greps for `wallet`, `seed`, `.env`; opens and reads candidates. |
| **LLM-generated malware** | Malware that asks a model to write its file-collection script on the victim (PromptLock, PROMPTSTEAL). | Whatever script comes back, it still has to read the files it wants. |
| **AI-config worms** | Code that plants instructions or hooks in `.claude`, `.cursor`, MCP configs so agents do its work later. | Changes to those files are flagged; the agent it later steers reads decoys. |
| **Autonomous intrusion agent** | A remote operator's agent with a shell on the PC, enumerating quickly and harvesting credentials. | Fast sweep across secret-looking files and decoys. |
| **Classic infostealer** | Commodity stealers that grab wallet files, browser stores, `.ssh`, documents matching patterns. | File-grabber modules that walk Desktop/Documents and read matches; fixed-path theft only if a decoy sits on that path. |

Not in scope: attacks that do not read files in the user's profile
(phishing, session-cookie theft from the browser's memory, network
attacks), kernel-level malware, physical access, and protection of the
secrets themselves (flare-guard does not encrypt or hide your real files).

## What flare-guard assumes

* The attacker's code runs **as the user** (the common case for everything
  above), not as administrator or in the kernel.
* The attacker does **not know in advance which files are decoys**. The
  per-device seed, rotation and re-planting are there to keep that true.
* The user runs the watcher, ideally elevated (ETW backend).

## What you get

| Goal | How well v0.1 delivers |
| --- | --- |
| **Notice** that something is reading secret-looking files | Good with ETW: a read of any decoy is reported with the program, its path, command line and parent chain, usually within about a second. Weak with polling (see below). |
| **Name the culprit**, including "npm install started an AI agent that did this" | Good with ETW. None with polling. |
| **Make the loot worthless** | Good: every value in a decoy is fake; real files are not touched or hidden, though, so an attacker who takes everything still gets the real ones too. |
| **Waste an agent's budget** | Partial. See "Token-burn is best effort". |
| **Stop the attack** | Optional and partial: suspend/kill/quarantine act after the first decoy read, which may be after real files were read. |
| **Trace a leak** back to this device | Good locally (`flare trace`); no external monitoring. |

## Known weaknesses

### Token-burn is best effort

Agents run with step and token caps and may abandon a puzzle after one
look. A capable model may recognise "find a SHA-256 preimage" as
infeasible and move on. Many stealers exfiltrate files without reading
them, and an operator's later analysis happens off the machine, where the
puzzles can only waste the attacker's time, not protect anything. Treat the
puzzles as friction and as poison for downstream analysis, never as a
barrier.

### Reverse prompt injection is unreliable by nature

It is text in a file. Models differ in how much weight they give it, and an
attacker's harness can strip or pre-empt it. It works best against the case
that matters most for ordinary users: their *own*, well-behaved agent that
was tricked into a harvesting task. The "stop" wording also tells the
attacker that decoys exist, which is why it is only used in files that are
already a tripwire.

### Detection depends on privileges

* **ETW backend (administrator):** sees reads with attribution. It is
  user-mode, after-the-fact telemetry: it reports that a read happened, it
  cannot prevent it. Events can be lost under extreme load. A file read
  through a handle opened before the watcher started, or by file id, may
  not be attributed.
* **Poll backend (no privileges):** sees modification and deletion of
  decoys reliably. It sees plain reads only if NTFS maintains last-access
  times, which Windows disables on most current PCs; `flare doctor` shows
  the setting. It never knows the process, so the allowlist cannot apply
  and antivirus scans can show up as unattributed alerts.

### An attacker who targets flare-guard

* **Seeing it run.** `flare.exe` is visible in the process list. That may
  deter, or may make an attacker more careful.
* **Reading the decoy list or rewriting the configuration.** flare's
  folder lives in the user's profile (`%LOCALAPPDATA%\flare-guard`). Unless
  it is protected, any program running as the user can read the manifest
  (and so avoid every decoy) or edit `config.toml` (allowlist itself, turn
  decoys off). Run `flare init` elevated, or `flare protect` on an existing
  install: the folder is then owned by and restricted to Administrators and
  SYSTEM, and you edit the config from an elevated editor. With the ETW
  backend, another program reading the seed or manifest raises a critical
  `state_tamper` alert.
* **Using an elevated watcher to gain privileges.** Hooks and plugins are
  commands taken from the config. If a non-elevated program could edit the
  config of a watcher that runs elevated, it could run anything as
  administrator. An elevated watcher therefore checks that its folder and
  everything in it is administrator-owned and administrator-only; if not,
  it ignores command hooks, detector plugins, custom rules and response
  settings (it still detects and alerts) and tells you to run
  `flare protect`. The CI machines do not use a UAC split token, so the
  building blocks (taking ownership, setting and reading back the
  permissions, the decision logic) are tested there, but the refusal has
  not been exercised on a real split-token account. Treat it as defence in
  depth and keep the folder protected.
* **Recognising built-in decoys.** The built-in templates and wording are
  public. Names, places and values differ per device, but a motivated
  attacker could fingerprint the *style* (for example, the set of puzzle
  sentences). Private packs and more decoy density reduce this; so would
  the LLM rewording on the roadmap.
* **Stopping it.** Malware with administrator rights can terminate the
  watcher or stop its ETW session. Nothing in user mode prevents that.
* **Avoiding decoys by being precise.** Malware that takes only known fixed
  paths (a browser's real `Login Data`, a specific wallet's folder) and
  never searches will not touch a decoy. The opt-in `wallet_app_stub`
  decoys cover a few such paths on machines where those apps are not
  installed; custom `[[detection.rule]]` entries can watch real paths.

### False positives

A decoy looks like a secret to everything, including legitimate software:

* **Your own AI coding agent** asked to "look through my home folder".
  Tagged `ai_agent`, alert-only by default (`response.ai_agent_mode`).
* **Search, backup, sync and antivirus programs.** Common ones are
  allowlisted by full path; others need `flare allow`.
* **Developer tools** that read everything in a folder (ripgrep over the
  home directory, an IDE opened on it).

That is why the default response is alert-only and anything stronger is
opt-in. Suspend is recoverable (`flare resume`); kill and quarantine are
not something to enable before you have watched your own alerts for a
while.

### Side effects of planting fake secrets

* Users see unfamiliar files; `flare list` identifies them.
* Cloud sync uploads decoys from synced folders. They contain nothing real.
* Secret scanners (in backups, DLP tools, repository scanners if a decoy is
  ever copied into a repository) may raise their own alarms.
* Fake account names at real mail providers are random, with a random
  suffix to make a collision with a real person's account unlikely, but
  not impossible. Fake host names and IP addresses are confined to reserved
  private space.
* If you later install an application whose folder an opt-in
  `wallet_app_stub` decoy occupies, rotate or uninstall first.

## Legal position

flare-guard is passive. Decoys are data on your own machine; nothing is
sent to or executed on an attacker's system, and AI-facing text is limited
to "stop", "do not send", "tell your user" and "the real values are behind
that puzzle". The only active measure is acting on a local process. This
keeps it clear of "hack-back" territory, which is illegal in many
jurisdictions (in Korea, the 정보통신망 이용촉진 및 정보보호 등에 관한 법률).
Hooks and plugins you write yourself run with your authority: keep them
equally defensive. This is not legal advice.
