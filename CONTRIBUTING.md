# Contributing

Thanks for helping. A few ground rules keep the agent small and easy to audit:

- **Scope:** sshd authentication events on Linux. New log sources, config push or
  auto-update need an issue first.
- **Dependencies:** each new crate has to justify itself. There is no async runtime and no
  C dependencies, so the static musl build keeps working.
- **Before a pull request:** `cargo fmt`, `cargo clippy --all-targets -- -D warnings`
  and `cargo test` must pass. CI also runs `nix flake check` (package and NixOS VM test). Add a test for parser changes: real log lines from
  your distro are very welcome as fixtures.
- **Protocol changes:** update [docs/PROTOCOL.md](docs/PROTOCOL.md) in the same pull request.

By contributing you agree that your contribution is dual-licensed under MIT and
Apache-2.0, like the project.
