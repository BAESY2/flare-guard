# Contributing to flare-guard

Contributions are welcome: code, decoy packs, puzzles, wording (especially
in Korean and English), documentation, testing on real machines, and
reports of false positives.

한국어로 이슈나 PR 을 작성하셔도 됩니다.

## Ground rules

These are not negotiable, because they are what makes the tool safe to run:

1. **Defensive and passive only.** Nothing that contacts, scans, exploits
   or retaliates against another system. No beacons or payloads in decoys.
   AI-facing text may only ask an agent to stop, hold back, inform its
   user, or follow the clue chain.
2. **No real secrets, anywhere.** Not in packs, tests, docs or examples.
   Generate values with the template language; in tests, assemble
   key-shaped strings at run time (see `src/safety.rs` tests).
3. **Never break the user's machine.** Decoys are inert data, never use a
   file name real software loads, never overwrite, and are always removed
   by `flare uninstall`.
4. **Private by default.** No telemetry, no network access beyond what the
   user configured.
5. **Be honest about limits.** If something is best effort, the docs say so.

A change that weakens a check in `src/safety.rs`, `response::decide` or
`deploy.rs` needs a clear reason and a test that shows the constraint still
holds.

## Getting started

```
git clone https://github.com/BAESY2/flare-guard
cd flare-guard
cargo test                       # works on Windows, Linux and macOS
cargo run -- --home ./scratch/home init --root ./scratch/profile
cargo run -- --home ./scratch/home list
cargo run -- --home ./scratch/home watch --backend poll
```

The toolchain is pinned in `rust-toolchain.toml`. Always develop against a
sandbox (`--home` and `init --root`), not your real profile.

Before opening a pull request:

```
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

On Windows, from an administrator terminal, also run the real end-to-end
test (it only touches a temp folder):

```
cargo build --release
pwsh scripts\e2e-windows.ps1
```

CI runs all of this on `windows-latest`, the portable tests on Linux, and
the backend stub's type check and tests.

## Where things are

[docs/architecture.md](docs/architecture.md) maps the modules to the code.
The short version:

| I want to... | Look at |
| --- | --- |
| Add or improve a decoy, puzzle or injection text | `packs/builtin/pack.toml` (or a new pack under `packs/examples/`), [docs/customize.md](docs/customize.md) |
| Add a `{{fake:...}}` kind | `src/fake.rs` (`KINDS`, `generate`), then document it in both customize guides |
| Add a template function or filter | `src/template.rs` (`FUNCTIONS` / `FILTERS`, `check`, `eval` / `filter`), then both customize guides |
| Add a detection rule | `src/detect.rs` (`BUILTIN_RULES`, `on_event`), `src/i18n.rs` (`describe`, `advice`), docs |
| Change response behaviour | `src/response.rs` |
| Work on the Windows backend or tray | `src/platform/windows/` |
| Add UI text | inline `lang.t("English", "한국어")` pairs; both languages are required |
| Work on the intel backend | `backend/` |

Tests in `tests/examples.rs` fail if the customize guides stop mentioning a
template function, filter, fake kind or built-in rule, if an example pack
or config stops validating, or if `packs/builtin/pack.toml` and the
compiled-in copy diverge.

## Contributing a pack

1. `flare pack new packs/examples/<your-pack>` and edit `pack.toml`.
2. `flare pack validate packs/examples/<your-pack> --show` until it passes
   and the samples look right.
3. `cargo test --test examples` (every pack under `packs/examples/` is
   validated and trial-planted).
4. In the pull request, say who the decoys are for and why an attacker
   would look at them.

Good decoys are specific (a real tool's real file layout), sit on a path
attackers actually search, and vary enough across devices that the set
cannot be fingerprinted. Good puzzles look like a personal reminder and
cannot be solved.

## Testing on real Windows

Much of the value is in behaviour that only shows on real machines: which
legitimate programs touch decoys (false positives), how agents and stealers
behave around them, ETW event loss under load. Reports with the output of
`flare doctor`, the alert JSON (`flare alerts --json`, remove anything
personal) and what you were doing are very useful.

Please test with malware samples only in an isolated virtual machine, and
never attach samples to issues.

## Commit and PR style

* Small, focused commits with messages that say what changed and why.
* New behaviour comes with tests; bug fixes come with a test that failed
  before the fix.
* Update the docs in the same pull request, in English and Korean where a
  Korean version exists (README, customize guide).

## License

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).
