# `saif-bot` — Pure-Rust Multi-Harness, Multi-Account & Tailscale Mesh Control Plane

**`saif-bot`** is **Pillar 5 (`SAIF-Fleet`)** of the 6-Pillar SAIF architecture: a 100% Pure-Rust (`rustc 1.100.0`, zero Python/Node runtime dependencies, zero Electron) fleet control plane engineered to orchestrate isolated `agy`, `claude`, `codex`, and [`saif-acp`](https://github.com/ridloabelian/saif-agent) sessions across a Tailscale mesh.

> See [PRD.md](PRD.md) for the complete Product Requirements Document, SQLite WAL schema, 10 Architectural Invariants, and Wave 1–5 roadmap.

---

## Ecosystem Separation

- **[`saif-agent`](https://github.com/ridloabelian/saif-agent) (`Pillar 2 / SAIF-Agent`)** — Autonomous cognitive agent & ACP stdio server (`saif`, `saif-acp`) tracking `NousResearch/hermes-agent`.
- **`saif-bot` (`Pillar 5 / SAIF-Fleet`)** — Fleet orchestrator managing multi-account `LoginProfile` capsules, quota & `429` mid-turn fallback, `SaifGuard` RAM/MCP admission control, persistent PTY multiplexing, `git worktree` + diff annotations, Tailscale Mesh RPC, and mobile PWA/TUI/Telegram control surfaces.

---

## Current Status: Wave 3 (Embedded WASM PWA, Web Push VAPID, Telegram Approvals & `ratatui` TUI)

| Crate | Scope | Status |
|---|---|---|
| `saif-bot-core` | WASM-compatible domain models, RPC contracts, config, VT100 `TerminalScreenBuffer`, secret & patch redaction | Wave 1–3 |
| `saif-bot-vault` | Bundled SQLite WAL + FTS5 (`trigram`), thread, diff-annotation, approval & Web Push persistence, fail-closed `SecretScope`, `LoginProfile` capsules, `agy usage --json` parser, Fallback FSM | Wave 1–3 |
| `saif-bot-git` | Isolated `git worktree` + `PortAllocator`, unified diff parser, `<diff_review>` annotation prompts, guarded commit/push, `< 50 MiB` secret-free migration patch bundles | Wave 2–3 |
| `saif-bot-runtime` | `SaifGuard` RAM/MCP auditor, `AcpStdioAdapter` (`agy`/`saif-acp`), `ClaudeStreamAdapter`, `CodexExecAdapter`, `BROWSER=true` login guard, persistent `portable-pty` Unix socket mux, `InboxDetector`, `FallbackExecutor` | Wave 1–3 |
| `saif-bot-pwa` | Pure-Rust `wasm32-unknown-unknown` mobile-first PWA state engine + linear-memory FFI (`saif_bot_pwa.wasm`) | Wave 3 |
| `saif-bot-web` | `axum 0.8` REST/WS server embedding `saif_bot_pwa.wasm`, `ApprovalBroker`, RFC 8291/8292 `ring` VAPID Web Push, Telegram inline approval cards | Wave 3 |
| `saif-bot-tui` | Native `ratatui 0.30` + `crossterm` SSH TUI (`Inbox`, `Chat/PTY` toggle, `Diff`, `Approvals`, 1-tap hot-swap) | Wave 3 |
| `saif-bot-cli` | Unified `saif-bot` binary (`doctor`, `guard`, `profile`, `thread`, `daemon`, `tui`, `approve`, `deny`, `push`) | Wave 1–3 |
| `saif-bot-conformance` | 5 golden `.jsonl` replay suites + Wave 2–3 live PTY/fallback/ACP/worktree/Web/VAPID/Telegram/TUI E2E tests | Wave 1–3 |

Waves 4–5 add Tailscale Mesh RPC (`delegate_task` & atomic `Move Thread`), `systemd`/`launchd` service units, and final release hardening.

---

## Quickstart (Wave 1–3)

```bash
# Build release binary (with embedded wasm32 PWA)
cargo build --manifest-path crates/saif-bot-pwa/Cargo.toml --target wasm32-unknown-unknown --release
cp crates/saif-bot-pwa/target/wasm32-unknown-unknown/release/saif_bot_pwa.wasm crates/saif-bot-web/assets/saif_bot_pwa.wasm
cargo build --release --bin saif-bot

# Inspect host readiness, binaries, RAM, and live MCP footprint
saif-bot doctor
saif-bot guard ram --harness agy
saif-bot guard mcp-audit

# Provision an isolated LoginProfile capsule (~/.saif-bot/capsules/<id>/)
saif-bot profile add agy-01 --harness agy --label "Primary Pro"
saif-bot profile login agy-01   # BROWSER=true headless OAuth capture
saif-bot profile list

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
