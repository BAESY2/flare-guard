# Security policy

flare-guard is a security tool that can run with administrator rights and
writes files into your profile. Bugs in it matter. Thank you for looking.

## Reporting a vulnerability

Please report privately, not in a public issue:

* Use GitHub's **"Report a vulnerability"** button on the repository's
  Security tab (private vulnerability reporting), or
* if that is unavailable, open an issue that says only "security contact
  requested" and a maintainer will arrange a private channel.

Include what you found, how to reproduce it, the version or commit, and
your Windows version. You will get an acknowledgement as soon as a
maintainer has seen it. This is a volunteer project without a guaranteed
response time; we aim to acknowledge within a week and to credit reporters
who want credit. Please allow time for a fix before publishing details.

## What counts

Especially interesting:

* **Anything that makes flare-guard harmful to its own user**: a decoy
  written outside the profile, over an existing file, under a name a real
  program loads, or as something executable; uninstall leaving files
  behind or deleting a file flare did not plant; the response engine
  acting on a process it must never touch.
* **Pack or config input that bypasses the safety checks** in
  `src/safety.rs` / `src/pack.rs` (path traversal, a way to read local data
  into a decoy, a way to smuggle directives into AI-facing text).
* **Privilege problems**: the elevated watcher being tricked by event data
  (paths, process names, command lines) or by files in its state folder
  into doing something on behalf of an unprivileged program.
* **Hooks and plugins**: injection into hook commands, a plugin escaping
  the response policy, or any way for a non-elevated program to make an
  elevated watcher run a command (the watcher only trusts a folder that is
  administrator-owned and administrator-only; see `flare protect`).
* **Privacy**: anything identifying in the intel report format, or any
  network traffic that is not a user-configured webhook or the opt-in
  intel endpoint.
* **Detection bypasses with broad effect**: a general way to read decoys
  without an ETW-backend alert, or to make flare-guard blind without
  administrator rights.

Known and documented limitations are listed in the README and in
[docs/threat-model.md](docs/threat-model.md) (for example: polling cannot
attribute reads; administrator-level malware can stop the watcher; built-in
wording is public). Reports that improve on those are welcome as normal
issues or pull requests.

## Supported versions

Only the latest release and the `main` branch receive fixes.

## Project rules that are also security boundaries

* flare-guard is defensive and passive. It never connects to, scans or
  attacks another system, and contributions that add such behaviour
  ("hack-back", beaconing payloads, exploits in decoys) are not accepted.
* Decoys contain only generated fake values. Never commit real credentials
  to this repository, including in tests, packs and documentation. Test
  fixtures build key-shaped strings at run time for that reason.
* No telemetry. Nothing leaves the machine unless the user configures a
  webhook or enables intel sharing.
