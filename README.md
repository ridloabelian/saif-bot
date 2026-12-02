# `saif-bot` — Pure-Rust Multi-Harness, Multi-Account & Tailscale Mesh Control Plane

**`saif-bot`** is **Pillar 5 (`SAIF-Fleet`)** of the 6-Pillar SAIF architecture: a 100% Pure-Rust (`rustc 1.100.0`, zero Python/Node runtime dependencies, zero Electron) fleet control plane engineered to orchestrate isolated `agy`, `claude`, `codex`, and [`saif-acp`](https://github.com/ridloabelian/saif-agent) sessions across a Tailscale mesh.

> See [PRD.md](PRD.md) for the complete Product Requirements Document, SQLite WAL schema, 10 Architectural Invariants, and Wave 1–5 roadmap.

---

## Ecosystem Separation

- **[`saif-agent`](https://github.com/ridloabelian/saif-agent) (`Pillar 2 / SAIF-Agent`)** — Autonomous cognitive agent & ACP stdio server (`saif`, `saif-acp`) tracking `NousResearch/hermes-agent`.
- **`saif-bot` (`Pillar 5 / SAIF-Fleet`)** — Fleet orchestrator managing multi-account `LoginProfile` capsules, quota & `429` mid-turn fallback, `SaifGuard` RAM/MCP admission control, persistent PTY multiplexing, `git worktree` + diff annotations, Tailscale Mesh RPC, and mobile PWA/TUI/Telegram control surfaces.

---

## Current Status: Wave 1 (Core, Vault, SaifGuard, CLI & Conformance)

| Crate | Scope | Status |
|---|---|---|
| `saif-bot-core` | WASM-compatible domain models, RPC contracts, config, VT100 `TerminalScreenBuffer`, secret & patch redaction | Wave 1 |
| `saif-bot-vault` | Bundled SQLite WAL + FTS5 (`trigram`), fail-closed `SecretScope`, `LoginProfile` capsules, `agy usage --json` parser, Fallback FSM | Wave 1 |
| `saif-bot-runtime` | Native `/proc/meminfo` & `/proc/<pid>` MCP RSS auditor (`SaifGuard`), admission control, binary probing | Wave 1 |
| `saif-bot-cli` | Unified `saif-bot` binary (`doctor`, `guard`, `profile`) | Wave 1 |
| `saif-bot-conformance` | Golden `.jsonl` replay suites for redaction, quota/fallback, and RAM admission | Wave 1 |

Waves 2–5 add multi-harness ACP/PTY supervision, `git worktree` + diff annotations, embedded `wasm32` PWA + Web Push VAPID, `ratatui` TUI, Telegram approval cards, and Tailscale Mesh `Move Thread`.

---

## Quickstart (Wave 1)

```bash
# Build release binary
cargo build --release --bin saif-bot

# Inspect host readiness, binaries, RAM, and live MCP footprint
saif-bot doctor
saif-bot guard ram --harness agy
saif-bot guard mcp-audit

# Provision an isolated LoginProfile capsule (~/.saif-bot/capsules/<id>/)
saif-bot profile add agy-01 --harness agy --label "Primary Pro"
saif-bot profile list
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
