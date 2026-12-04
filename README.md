# `saif-bot` — Pure-Rust Multi-Harness, Multi-Account & Tailscale Mesh Control Plane

**`saif-bot`** is **Pillar 5 (`SAIF-Fleet`)** of the 6-Pillar SAIF architecture: a 100% Pure-Rust (`rustc 1.100.0`, zero Python/Node runtime dependencies, zero Electron) fleet control plane engineered to orchestrate isolated `agy`, `claude`, `codex`, and [`saif-acp`](https://github.com/ridloabelian/saif-agent) sessions across a Tailscale mesh.

> See [PRD.md](PRD.md) for the complete Product Requirements Document, SQLite WAL schema, 10 Architectural Invariants, and Wave 1–5 roadmap.

---

## Ecosystem Separation

- **[`saif-agent`](https://github.com/ridloabelian/saif-agent) (`Pillar 2 / SAIF-Agent`)** — Autonomous cognitive agent & ACP stdio server (`saif`, `saif-acp`) tracking `NousResearch/hermes-agent`.
- **`saif-bot` (`Pillar 5 / SAIF-Fleet`)** — Fleet orchestrator managing multi-account `LoginProfile` capsules, quota & `429` mid-turn fallback, `SaifGuard` RAM/MCP admission control, persistent PTY multiplexing, `git worktree` + diff annotations, Tailscale Mesh RPC, and mobile PWA/TUI/Telegram control surfaces.

---

## Current Status: Wave 5 Complete (`v0.1.0` — 10/10 Crates, Service Units, CI/Release, Conformance)

| Crate | Scope | Status |
|---|---|---|
| `saif-bot-core` | WASM-compatible domain models, RPC contracts, config, VT100 `TerminalScreenBuffer`, secret & patch redaction | Wave 1–5 |
| `saif-bot-vault` | Bundled SQLite WAL + FTS5 (`trigram`), thread/turn/migration ledger, diff annotations, approvals, Web Push, fail-closed `SecretScope`, `LoginProfile` capsules, `agy usage --json`, Fallback FSM | Wave 1–5 |
| `saif-bot-git` | Isolated `git worktree` + `PortAllocator`, unified diff parser, `<diff_review>` annotations, guarded commit/push, `< 50 MiB` secret-free migration patch bundles | Wave 2–5 |
| `saif-bot-runtime` | `SaifGuard` Linux `/proc` & macOS `sysctl`/`vm_stat`/`ps` RAM/MCP auditor, `AcpStdioAdapter` (`agy`/`saif-acp`), `ClaudeStreamAdapter`, `CodexExecAdapter`, `BROWSER=true` login guard, persistent `portable-pty` Unix socket mux, `InboxDetector`, `FallbackExecutor` | Wave 1–5 |
| `saif-bot-mesh` | Tailscale `status --json` discovery, `tailscale0` bind guards, HMAC-SHA256 + Ed25519 anti-replay RPC (`100.x.x.x:7420`), `DelegateScheduler`, atomic `< 50 MiB` `MoveThreadCoordinator` | Wave 4–5 |
| `saif-bot-pwa` | Pure-Rust `wasm32-unknown-unknown` mobile-first PWA state engine + linear-memory FFI (`saif_bot_pwa.wasm`) | Wave 3–5 |
| `saif-bot-web` | `axum 0.8` REST/WS server embedding `saif_bot_pwa.wasm`, `ApprovalBroker` (including `move_thread` gate), RFC 8291/8292 `ring` VAPID Web Push, Telegram inline approval cards | Wave 3–5 |
| `saif-bot-tui` | Native `ratatui 0.30` + `crossterm` SSH TUI (`Inbox`, `Chat/PTY` toggle, `Diff`, `Approvals`, 1-tap hot-swap) | Wave 3–5 |
| `saif-bot-cli` | Unified `saif-bot` binary (`doctor`, `guard`, `profile`, `thread`, `mesh`, `service`, `daemon`, `tui`, `approve`, `deny`, `push`) | Wave 1–5 |
| `saif-bot-conformance` | 6 golden `.jsonl` replay suites + Wave 2–4 live PTY/fallback/ACP/worktree/Web/VAPID/Telegram/TUI & 3-node Mesh E2E tests | Wave 1–5 |

Automated GitHub Actions CI & multi-platform release pipelines live under [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/release.yml`](.github/workflows/release.yml).

---

## Quickstart

```bash
# Build & install release binary (with embedded wasm32 PWA)
cargo build --manifest-path crates/saif-bot-pwa/Cargo.toml --target wasm32-unknown-unknown --release
cp crates/saif-bot-pwa/target/wasm32-unknown-unknown/release/saif_bot_pwa.wasm crates/saif-bot-web/assets/saif_bot_pwa.wasm
cargo build --release --bin saif-bot
install -m 0755 target/release/saif-bot ~/.local/bin/saif-bot

# Inspect host readiness, binaries, RAM, and live MCP footprint
saif-bot doctor
saif-bot guard ram --harness agy
saif-bot guard mcp-audit

# Provision an isolated LoginProfile capsule (~/.saif-bot/capsules/<id>/)
saif-bot profile add agy-01 --harness agy --label "Primary Pro"
saif-bot profile login agy-01   # BROWSER=true headless OAuth capture
saif-bot profile list

# Tailscale Mesh discovery, cluster keys, signed RPC, & Move Thread
saif-bot mesh status
saif-bot mesh init-keys
saif-bot mesh serve --node-id saif-group
saif-bot mesh delegate --target auto --repo /path/to/repo --title "Remote subtask" --harness saif-acp --prompt "..."
saif-bot thread move <thread-id> --to-node gmktec --remote-repo /path/to/repo

# Render systemd (--user) or macOS launchd service units & Tailscale Serve ingress
saif-bot service render --platform systemd --trust-tailscale-header --out ~/.config/systemd/user/saif-bot.service
saif-bot service render --platform launchd --out ~/Library/LaunchAgents/com.ridlo.saif-bot.plist
saif-bot service tailscale-serve

# Generate VAPID keys, launch control plane daemon, or attach SSH TUI
saif-bot push generate-vapid --subject mailto:admin@ridlo.id
saif-bot daemon --bind 127.0.0.1:7421 --trust-tailscale-header
saif-bot tui --ws-url ws://127.0.0.1:7421/ws
saif-bot approve <approval-id>
```

State is stored under `~/.saif-bot` (override via `SAIF_BOT_HOME` or `--home`).

---

## Acknowledgments

`saif-bot` builds constructively on open-source engineering patterns from:
- [`leepokai/Codync`](https://github.com/leepokai/Codync) (Apache-2.0) — isolated multi-account `LoginProfile` & automatic mid-turn fallback patterns
- [`herdrdev/herdr`](https://github.com/herdrdev/herdr) (Apache-2.0) — persistent PTY multiplexing & Inbox status detection
- [`pingdotgg/t3code`](https://github.com/pingdotgg/t3code) (MIT) & [`stablyai/orca`](https://github.com/stablyai/orca) (MIT) — `git worktree` isolation, line diff annotations, hot-swap UX, & cross-machine thread migration

---

## License

Released under the [MIT License](LICENSE).
