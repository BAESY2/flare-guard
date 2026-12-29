## What and why

<!-- What does this change, and what problem does it solve? -->

## Safety checklist

- [ ] Defensive and passive only: nothing here contacts, scans or acts on another system.
- [ ] No real secrets in code, tests, packs or docs (key-shaped test strings are built at run time).
- [ ] Decoys stay inert, inside the profile, under names no real program loads, and are removed by `flare uninstall`.
- [ ] If a check in `src/safety.rs`, `response::decide` or `deploy.rs` changed, a test shows the constraint still holds.

## Testing

- [ ] `cargo fmt --all`, `cargo clippy --all-targets -- -D warnings`, `cargo test`
- [ ] On Windows (if the change touches `src/platform/windows` or detection): `pwsh scripts\e2e-windows.ps1` from an administrator terminal
- [ ] Docs updated (English and Korean where a Korean version exists)
