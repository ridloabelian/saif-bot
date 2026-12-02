# `saif-bot` — Product Requirements Document (PRD) & Architecture Blueprint

> **Status:** Accepted v0.1.0 (ACC: 1A, 2A, 3A, 4A — 2026-12-03)  
> **Posisi Ekosistem:** Pilar 5 (`SAIF-Fleet`) dalam Arsitektur 6 Pilar SAIF  
> **Target Implementasi:** 100% Pure-Rust Workspace (`rustc 1.100.0`, `edition = 2021`)  
> **Target Artefak Utama:** Single Static Binary `saif-bot` (`~12–16 MB`) + Embedded `wasm32-unknown-unknown` PWA + Native `ratatui` TUI  

---

## 1. Executive Summary & Posisi di 6 Pilar SAIF

**`saif-bot`** adalah **Multi-Harness, Multi-Account & Tailscale Multi-Node Control Plane** berbasis 100% Pure-Rust untuk mengorkestrasi puluhan sesi agen koding otonom di seluruh infrastruktur milik Ridlo Abelian. Berbeda dengan agen kognitif tunggal atau IDE desktop berat berbasis Electron, `saif-bot` bertindak sebagai **bidang kendali armada (*Fleet Control Plane*)** yang menyatukan empat *harness* agen utama di bawah satu antarmuka kendali deterministik:

1. **`agy` (`1.5.22+`)** — Google Antigravity CLI melalui ACP stdio (`agy acp`) & pembaca kuota `agy usage --json`.
2. **`claude` (`2.1.333+`)** — Claude Code melalui `CLAUDE_CONFIG_DIR` terisolasi, `--print --input-format stream-json --output-format stream-json`, serta mode PTY interaktif.
3. **`codex` (`codex-cli 0.172.0+`)** — OpenAI Codex CLI melalui `CODEX_HOME` terisolasi, `codex exec --json` / `codex app-server`, serta mode PTY interaktif.
4. **`saif-acp` (`0.1.3+`)** — Server ACP stdio Pure-Rust dari `saif-agent` (`SAIF_HOME` terisolasi) sebagai pekerja kognitif otonom berdaulat tanpa ketergantungan vendor pihak ketiga.

### Pemisahan Peran dalam Arsitektur 6 Pilar SAIF

| Pilar SAIF | Komponen Utama | Tanggung Jawab Tegas | Batas Tanggung Jawab (Tidak Boleh Tumpang Tindih) |
|---|---|---|---|
| **6. SAIF-Guard** | `saif-bot-runtime` (`SaifGuard`) + `saif-bot-vault` | Admission control berbasis RAM, audit RSS MCP, fail-closed `SecretScope`, redaksi log, filter patch, human-approval gate | Tidak menggantikan kernel sandbox OS/Docker di dalam `saif-agent` |
| **5. SAIF-Fleet** | **`saif-bot`** *(dokumen ini)* | Manajemen kapsul `LoginProfile`, rotasi/fallback lintas akun & harness, PTY multiplexer persisten, `git worktree` + anotasi diff, mesh RPC Tailscale, PWA/TUI/Telegram | Tidak mengimplementasikan ulang loop LLM kognitif atau protokol tool execution milik `saif-agent` |
| **4. SAIF-Router** | `OmniRoute` (`100.101.53.76:20128`) | Gateway HTTP LLM API, rotasi API key/OAuth level request HTTP, metering biaya token | Tidak mengelola proses PTY, `git worktree`, atau lifecycle CLI/ACP lokal per host |
| **3. SAIF-Brain** | Obsidian Vault + `ridlo.id` + `vault.db` + `~/.gemini/config` | Memori jangka panjang, Zettelkasten, skills (`~/.gemini/config/skills`), dan `mcp_config.json` | Tidak disinkronkan secara dua arah oleh `saif-bot` (mencegah bloat/loop memori) |
| **2. SAIF-Agent** | `saif-agent` (`v0.1.3`, `saif` `15.2 MiB`, `saif-acp` `10.9 MiB`) | Mesin kognitif mandiri + ACP stdio server (`saif-acp`) dengan paritas lockfile `UPSTREAM_LOCK.json` terhadap `NousResearch/hermes-agent` | Tidak mengelola fleet multi-node Tailscale atau multi-akun `agy`/`claude`/`codex` |
| **1. SAIF-Cloud** | 17 Node Tailscale Mesh (`1.104.7`, `tail55b8e3.ts.net`) | Compute fisik & jaringan WireGuard terenkripsi antar VPS, mini PC, desktop, dan laptop | Tidak memerlukan relay SaaS atau control plane eksternal pihak ketiga |

### Diagram Arsitektur Ekosistem & Data Flow

```mermaid
flowchart TB
    subgraph Surfaces["3 Permukaan Kendali (Zero Electron / Zero App Store)"]
        PWA["Mobile PWA (Axum + wasm32) via Tailscale Serve HTTPS + Web Push VAPID"]
        TUI["Native SSH TUI (ratatui + crossterm)"]
        TG["Telegram Inline Approval Cards (/approve, /deny, /swap)"]
    end

    subgraph ControlPlane["saif-bot Control Plane (Single Static Rust Binary ~12-16 MB)"]
        WEB["saif-bot-web: Axum REST/WS + ApprovalBroker + Push Sender"]
        CORE["saif-bot-core: Domain, RPC Contract, InboxState, Secret Redaction"]
        VAULT["saif-bot-vault: SQLite WAL + LoginProfile Capsules + Fallback FSM"]
        GUARD["saif-bot-runtime: SaifGuard RAM/MCP Audit + PTY Mux + Harness Adapters"]
        GIT["saif-bot-git: git worktree + Port Allocator + Diff Annotation + Patch Export"]
        MESH["saif-bot-mesh: Tailscale Discovery + WireGuard RPC + Move Thread"]
    end

    subgraph Harnesses["4 Agent Harnesses (Terisolasi per Kapsul LoginProfile)"]
        AGY["agy acp v1.5.22+ (--gemini-dir & --app-data-dir)"]
        CLAUDE["claude v2.1.333+ (CLAUDE_CONFIG_DIR + stream-json / PTY)"]
        CODEX["codex v0.172.0+ (CODEX_HOME + exec --json / PTY)"]
        SAIF["saif-acp v0.1.3+ (SAIF_HOME + JSON-RPC 2.0 stdio)"]
    end

    subgraph Infra["Pilar Terkait"]
        PEERS["16 Peer Tailscale Nodes (saif-bot daemon mesh)"]
        ROUTER["Pilar 4: OmniRoute (100.101.53.76:20128)"]
        BRAIN["Pilar 3: Shared Skills & mcp_config.json (~/.gemini/config)"]
    end

    PWA <-->|"WSS + JSON-RPC"| WEB
    TUI <-->|"Unix Socket / WS"| WEB
    TG <-->|"Bot Webhook / Long-Poll"| WEB

    WEB --> CORE
    WEB --> VAULT
    WEB --> GUARD
    WEB --> GIT
    WEB --> MESH

    GUARD --> AGY
    GUARD --> CLAUDE
    GUARD --> CODEX
    GUARD --> SAIF

    AGY -.->|"Symlink Read-Only"| BRAIN
    SAIF -.->|"Optional HTTP Model Route"| ROUTER
    MESH <-->|"mTLS / HMAC over 100.x.x.x"| PEERS
```

### Sintesis Inspirasi Open-Source (Konstruktif)

`saif-bot` mensintesiskan pola rekayasa terbaik dari empat proyek open-source terkemuka dan memadukannya dengan guardrail produksi infrastruktur Ridlo:

- **Dari `leepokai/Codync` (`Apache-2.0`):** Isolasi `LoginProfile` per akun Google Antigravity (`--gemini-dir` & `--app-data-dir` terpisah sambil berbagi satu binary `agy` + symlink ke `skills` & `mcp_config.json` global), pembacaan kuota `/usage`, guard `BROWSER=true` untuk login OAuth di server headless, serta *mid-turn automatic fallback chain* dengan cooldown kapsul terparkir.
- **Dari `herdrdev/herdr` (`Apache-2.0`):** *Persistent PTY Multiplexer* (`portable-pty` + parser VT100) di balik Unix domain socket lokal agar sesi terminal tetap bertahan saat koneksi mobile terputus, detektor status Inbox (`NeedsYou`, `Working`, `Done`, `Idle`), dan TUI terminal responsif berbasis `ratatui`.
- **Dari `pingdotgg/t3code` (`MIT`) & `stablyai/orca` (`MIT`):** Isolasi otomatis `git worktree` + alokasi port & environment unik per task, *unified diff viewer* dengan anotasi komentar per baris yang dikembalikan ke agen, tombol `commit`/`push`/`PR`, *1-tap hot-swap* akun, perpindahan mulus *Chat UI <-> Raw Terminal* pada sesi yang sama, serta `delegate_task` lintas mesin dan *Move Thread* (migrasi histori + patch git `< 50 MB` tanpa `.env`) ke node lain.
- **Dari Stack Internal (`SAIF-Guard` & `mcp_audit.py`):** Pengukuran `/proc/meminfo` dan audit RSS proses MCP secara *native* sebelum *spawn* pekerja agar VPS berkapasitas terbatas tidak mengalami *OOM kill* dan dapat otomatis memindahkan beban ke node Tailscale yang lebih longgar.

---

## 2. Problem Statement Kuantitatif & Non-Goals (YAGNI)

### Bukti Kuantitatif di Infrastruktur Produksi Saat Ini

Pengukuran langsung pada host kendali utama (`saif-group`, Linux `x86_64`, `tailscale 1.104.7`) pada `2026-12-03` memperlihatkan celah operasional yang harus diselesaikan oleh `saif-bot`:

1. **Beban Memori per Sesi Agen CLI vs RAM Host Terbatas:**
   - Host `saif-group` memiliki total RAM `7,806,868 kB` (`7,623 MiB` / `~7.45 GiB`) dengan `MemAvailable` saat baseline idle/1-sesi sebesar `6,135,528 kB` (`5,889 MiB`) dan swap `1,987 MiB` (`678 MiB` terpakai).
   - Binary `agy` `1.5.22` berukuran `272.2 MB` di disk dan saat aktif memakan **`750.7 MB` RSS** (di luar child MCP), sedangkan `claude` `2.1.333` berukuran `396 MB`.
   - Audit `mcp_audit.py` pada sesi live `agy` mencatat **6 proses MCP aktif memakan `247.8 MB` RSS tambahan** (`npm exec @cloudflare/mcp-server-cloudflare` `83.7 MB` + child `node` `76.2 MB` + wrapper `sh` `1.9 MB` = `161.8 MB` untuk 1 server `npx-wrapper`; ditambah `github-mcp-server` `40.7 MB`, `agy-memory/mcp_server.py` `25.2 MB`, `vps-mcp/src/server.mjs` `20.0 MB`).
   - Total jejak memori 1 sesi `agy` + MCP penuh mencapai **`~998.5 MB` RSS** (atau `~300–500 MB` pada profil ringan tanpa `npx-wrapper`). Tanpa *admission control*, menjalankan `>= 6` sesi paralel pada VPS `7.45 GiB` berisiko langsung memicu *swap thrashing* atau *OOM killer*.
   - Sebagai pembanding kontras, daemon `saif` (`0.1.3`, `15.2 MiB` binary) pada host yang sama hanya memakan **`2.2 MB` RSS**.

2. **Fragmentasi 17 Node Tailscale & Puluhan Akun:**
   - Verifikasi `tailscale status --json` (`1.104.7`, MagicDNS `tail55b8e3.ts.net`) menunjukkan **17 node aktif online 100%** (1 host lokal `saif-group` + 16 peers: 13 Linux, 3 macOS, 1 Windows — meliputi `gmktec`, `omniroute`, `vps-sg-1`, `vps-us`, `vps-gcp-free`, `waqf-group`, `macmini`, `macmini-pro`, `macmini-pro-ridlo`, `macbook-pro`, `pc-desktop`, `ROG`, `MSI`, `fedora`, `omarchy`, `windows-desktop`).
   - Saat ini belum ada mekanisme otomatis untuk memantau sisa kuota `agy usage --json` (bucket per model/window) lintas akun & lintas node, mendistribusikan sesi ke node berkapasitas RAM besar, atau memindahkan thread kerja beserta perubahan git yang belum di-commit ke node lain.

3. **Keterputusan Kontrol Saat Mobile & Risiko Konflik Branch:**
   - Menjalankan agen via SSH biasa menyebabkan proses terhenti atau konteks layar hilang ketika jaringan seluler berpindah/putus.
   - Menjalankan banyak agen pada working tree git yang sama tanpa `worktree` menimbulkan tabrakan `git index.lock`, modifikasi file silang, dan benturan port dev server (`3000`/`8787`/`8788`).

4. **Observasi Perilaku CLI Harness yang Harus Ditangani di Layer Control Plane:**
   - Hasil inspeksi `--help` membuktikan bahwa `agy acp` menerima flag `--gemini-dir`, `--app-data-dir`, `--login`, `--stdio`, dan `--dangerously-skip-permissions`, sedangkan subcommand `agy usage --json` **menolak** `--gemini-dir` (`Error: flags provided but not defined: -gemini-dir`). Control plane wajib membungkus `agy usage --json` melalui isolasi `HOME` kapsul atau membaca slash command `/usage` lewat sesi ACP aktif.

### Non-Goals (YAGNI — Ketat pada Batas Scope)

Untuk menjaga binary tetap ramping (`~12–16 MB`) dan rilis bertahap terukur, `saif-bot` **tidak** akan membangun hal-hal berikut:

- **Bukan Wrapper Electron / Desktop GUI Webkit di MVP:** Tidak menyertakan Chromium/Electron atau `webkit2gtk` agar kompilasi di VPS headless Linux murni berjalan tanpa paket GUI X11/Wayland (mengikuti preseden `saif-agent` `ADR-002`).
- **Bukan Aplikasi Native iOS/Android App Store di MVP:** Tidak membuang waktu pada pipeline App Store review atau pajak distribusi mobile; mobile experience ditangani via Installable PWA + Web Push VAPID iOS 16.4+/Android, dengan kontrak JSON-RPC/WS bersih jika kelak ditambah shell SwiftUI Dynamic Island.
- **Bukan Pengganti `saif-agent` atau `OmniRoute`:** Tidak mengimplementasikan ulang 36 provider HTTP LLM atau tool runner milik `saif-agent`, dan tidak menduplikasi metering token/billing HTTP milik `OmniRoute`.
- **Bukan Cloud Relay Pihak Ketiga:** Tidak bergantung pada server relay/broker eksternal di luar Tailscale WireGuard mesh milik sendiri.
- **Bukan Alat Bypass Kuota / Spoofing:** Tidak melakukan spoofing identitas mesin, pembuatan akun otomatis, atau penghindaran batasan wajar vendor; distribusi kapsul (`3–5` akun per node) dan *cooldown* mematuhi batas pemakaian wajar.

---

## 3. Core Architectural Invariants (10 Jaminan Deterministik)

Mengikuti standar ketahanan `saif-agent`, seluruh crate `saif-bot` tunduk pada **10 Invariant Arsitektur Non-Negotiable**:

| # | Invariant | Jaminan Perilaku Deterministik | Crate Penegak |
|---|---|---|---|
| **1** | **Capsule Isolation & Shared Read-Only Config** | Setiap akun `LoginProfile` memiliki direktori auth & state terisolasi (`gemini_dir`/`app_data_dir` untuk `agy`, `CLAUDE_CONFIG_DIR` untuk `claude`, `CODEX_HOME` untuk `codex`, `SAIF_HOME` untuk `saif-acp`), berbagi 1 binary host dan symlink terkelola ke `~/.gemini/config/skills` & `mcp_config.json` tanpa pernah mencampur file token OAuth antar akun. | `saif-bot-vault` |
| **2** | **Fail-Closed `SecretScope` & Output Redaction** | Child process tidak pernah mewarisi secret lintas profil/akun. Semua log PTY, payload WebSocket, kartu Telegram, dan bundel *Move Thread* melewati `redact_sensitive_text` (Bearer, DB URI, API/Bot keys, CLI flags `--token`/`--api-key`/`--password`) sebelum ditulis atau dikirim. | `saif-bot-core`, `saif-bot-vault` |
| **3** | **Headless `BROWSER=true` & Non-Blocking OAuth** | Setiap spawn `agy acp --login` atau alur autentikasi interaktif pada node headless wajib menginjeksi `BROWSER=true` (atau interceptor URL lokal) dan timeout terikat sehingga binary tidak pernah hang menunggu `xdg-open`/GUI browser. | `saif-bot-runtime` |
| **4** | **RAM-Aware Admission Control (`SaifGuard`)** | Tidak ada sesi baru (`agy`, `claude`, `codex`, `saif-acp`) yang di-spawn secara lokal jika `MemAvailable - (base_harness_mb + mcp_estimated_mb + safety_headroom_mb) < min_reserve_mb`. Sistem wajib mengambil keputusan deterministik: `AdmitLocal`, `AdmitSlimMcp`, `OffloadRemote`, atau `RejectBackpressure`. | `saif-bot-runtime` |
| **5** | **Strict Worktree & Port Fence per Thread** | Setiap thread task kode berjalan di `git worktree` unik (`~/.saif-bot/worktrees/...`) dengan `SAIF_PORT_BASE` dan slot port eksklusif. Agen dilarang menyentuh primary checkout kecuali atas aksi eksplisit operator. | `saif-bot-git` |
| **6** | **Mid-Turn Checkpoint & Monotonic Fallback** | Ketika `429`, `MODEL_CAPACITY_EXHAUSTED`, atau quota bucket habis di tengah turn, *Fallback FSM* hanya melakukan transisi ke akun/harness berikutnya setelah menyimpan checkpoint histori + state worktree, mencegah duplikasi tool side-effect dan memarkir akun asal dalam `ParkedCooldown` dengan timer reset terukur. | `saif-bot-vault`, `saif-bot-runtime` |
| **7** | **Connection-Independent PTY Durability** | Proses agen berjalan di bawah PTY supervisor yang terikat pada daemon dan Unix domain socket `~/.saif-bot/run/<thread_id>.sock` dengan *scrollback ring buffer* persisten; putusnya WebSocket PWA atau SSH TUI tidak pernah mengirim `SIGHUP` atau memutus sesi. | `saif-bot-runtime` |
| **8** | **Clean Patch Migration (`< 50 MB`, Zero Secrets)** | Operasi `Move Thread` menolak keras berkas `.env*`, private keys (`*.pem`, `*.key`, `id_*`), file token auth, dan direktori build/vendor (`target/`, `node_modules/`), membatasi ukuran patch `< 50 MB`, dan memverifikasi kecocokan `base_commit_sha` di node tujuan sebelum membalik kepemilikan lease. | `saif-bot-git`, `saif-bot-mesh` |
| **9** | **Tailscale-Only Zero-Trust Transport** | Komunikasi antar-node hanya terjadi di atas antarmuka Tailscale (`100.x.x.x` / `fd7a:...` / `*.tail55b8e3.ts.net`), diautentikasi via Ed25519/HMAC-SHA256 request signing + anti-replay nonce (`<= 30s` skew) atau mTLS peer cert. Daemon menolak bind `0.0.0.0` publik secara default. | `saif-bot-mesh`, `saif-bot-web` |
| **10** | **Zero-Stub & Zero-OpenSSL Discipline** | Seluruh workspace mengadopsi `rustls` murni (tanpa dependensi `openssl-sys`), `rusqlite` `bundled` (SQLite + FTS5), `cargo clippy -- -D warnings`, serta larangan total `todo!()`, `unimplemented!()`, dan `.unwrap()` pada jalur fallible (paritas `saif-agent` `ADR-005` & `ADR-009`). | Semua Crate |

---

## 4. Desain Workspace Multi-Crate Rust

Workspace `saif-bot` disusun mengikuti pola bersih `saif-agent` (`Cargo.toml` root dengan `resolver = "2"`, `edition = "2021"`, profil rilis `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, serta `debug = 0` di `dev`/`test` agar jejak disk build di VPS tetap `< 3 GiB`).

### Workspace Dependency Graph (Acyclic DAG)

```mermaid
flowchart BT
    CORE["saif-bot-core"]
    VAULT["saif-bot-vault"]
    GIT["saif-bot-git"]
    RUNTIME["saif-bot-runtime"]
    MESH["saif-bot-mesh"]
    WEB["saif-bot-web"]
    PWA["saif-bot-pwa (wasm32 + rlib)"]
    TUI["saif-bot-tui"]
    CLI["saif-bot-cli (bin: saif-bot)"]
    CONF["saif-bot-conformance"]

    VAULT --> CORE
    GIT --> CORE
    RUNTIME --> CORE
    RUNTIME --> VAULT
    RUNTIME --> GIT
    MESH --> CORE
    MESH --> VAULT
    MESH --> GIT
    MESH --> RUNTIME
    PWA --> CORE
    WEB --> CORE
    WEB --> VAULT
    WEB --> GIT
    WEB --> RUNTIME
    WEB --> MESH
    TUI --> CORE
    CLI --> WEB
    CLI --> TUI
    CLI --> MESH
    CLI --> RUNTIME
    CLI --> VAULT
    CLI --> GIT
    CLI --> CORE
    CONF --> CLI
    CONF --> WEB
    CONF --> MESH
    CONF --> RUNTIME
    CONF --> GIT
    CONF --> VAULT
    CONF --> PWA
    CONF --> CORE
```

### Spesifikasi Detail 10 Crate Workspace

| # | Crate | Tanggung Jawab Inti | Tipe & Dependensi Kunci | Kontrak Publik Utama |
|---|---|---|---|---|
| 1 | **`saif-bot-core`** | Tipe domain (`NodeId`, `ProfileId`, `ThreadId`, `HarnessKind`, `InboxState`), skema JSON-RPC/WS untuk PWA/TUI/Future SwiftUI, `SaifBotConfig`, `SecretScope`, `redact_sensitive_text`, `TerminalScreenBuffer` (VT100 state) | Pure Rust (`serde`, `serde_json`, `thiserror`, `regex`, `chrono`, `uuid`) — **kompatibel `wasm32-unknown-unknown`** | `WsClientFrame`, `WsServerEvent`, `InboxState`, `HarnessKind`, `redact_sensitive_text()`, `TerminalScreenBuffer` |
| 2 | **`saif-bot-vault`** | Store SQLite WAL (`state.db`), FTS5 + trigram search, pengelola kapsul `LoginProfile` + symlink `~/.gemini/config/{skills,mcp_config.json}`, parser kuota `agy usage --json` & ACP `/usage`, *Account Fallback State Machine* & fair-use lock | `rusqlite (bundled)`, `dotenvy`, `sha2`, `tokio` | `VaultStore`, `LoginProfile`, `CapsuleLayout`, `QuotaBucket`, `AccountState`, `FallbackChainPolicy`, `LeaseGuard` |
| 3 | **`saif-bot-runtime`** | `HarnessAdapter` untuk `agy`, `claude`, `codex`, `saif-acp`; PTY Multiplexer persisten + Unix socket IPC; *InboxState* classifier; *Mid-turn fallback runner*; **`SaifGuard`** (`/proc/meminfo` + audit RSS MCP ala `mcp_audit.py`) | `portable-pty`, `tokio`, `tokio-util`, `async-trait`, `nix`/`libc` (Linux proc/signal) | `HarnessAdapter`, `PtySupervisor`, `PtySocketServer`, `SaifGuard`, `AdmissionDecision`, `McpFootprintReport`, `FallbackExecutor` |
| 4 | **`saif-bot-git`** | Manajemen `git worktree`, alokator port & `.env.worktree`, parser *unified diff* per hunk/baris, *diff annotation formatter* (`<diff_review>`), eksekutor `commit`/`push`/`gh pr`, generator & verifier patch `< 50 MB` bebas secret | `git` CLI wrapper terstruktur + pure-Rust diff parser, `ignore`, `sha2` | `WorktreeManager`, `PortAllocator`, `UnifiedDiff`, `DiffAnnotation`, `PatchBundle`, `export_clean_patch()`, `apply_clean_patch()` |
| 5 | **`saif-bot-mesh`** | Auto-discovery via `tailscale status --json`, *Node Registry*, klien/server RPC antar-node di atas Tailscale (`100.x.x.x`) ber-HMAC/mTLS, skor penjadwalan `delegate_task`, dan protokol atomik `Move Thread` | `axum`, `reqwest (rustls-tls)`, `sha2`, `hmac`, `ed25519-dalek` | `TailscaleDiscovery`, `MeshPeer`, `MeshClient`, `MeshServer`, `DelegateScheduler`, `MoveThreadCoordinator` |
| 6 | **`saif-bot-web`** | Control server HTTP/WSS (`axum 0.8`), host embedded `saif_bot_pwa.wasm` (`include_bytes!`), bridge *Chat <-> Raw Terminal*, endpoint anotasi diff, *Web Push VAPID* sender (RFC 8291/8292), `ApprovalBroker`, dan adapter Telegram inline approval cards | `axum (ws)`, `reqwest (rustls-tls)`, `p256`, `aes-gcm`, `hkdf`, `futures-util` | `WebServer`, `AppState`, `ApprovalBroker`, `VapidPushClient`, `TelegramApprovalAdapter` |
| 7 | **`saif-bot-pwa`** | Frontend WebAssembly Pure-Rust (`wasm32-unknown-unknown`, `cdylib` + `rlib`): state store dashboard mobile-first, renderer terminal grid VT100, diff viewer + sheet komentar baris, drawer 1-tap hot-swap akun, pembungkus Service Worker Push | `saif-bot-core`, `serde`, `serde_json` (plus minimal JS glue/Service Worker statis ter-embed di `saif-bot-web`) | `PwaUiState`, `saif_pwa_apply_event()`, `saif_pwa_feed_pty()`, `saif_pwa_render_state()` |
| 8 | **`saif-bot-tui`** | Antarmuka SSH terminal ultra-cepat (`saif-bot tui`): daftar Inbox antar-node, pane toggle Chat/PTY, meter kuota kapsul, inspector diff + shortcut `/approve`, `/deny`, `/swap` | `ratatui 0.30`, `crossterm 0.28`, `tokio-tungstenite (rustls)` | `TuiApp`, `InboxPane`, `ViewportPane`, `CapsuleBar`, `DiffOverlay` |
| 9 | **`saif-bot-cli`** | Binary tunggal `saif-bot`: subcommand `daemon`, `tui`, `thread`, `profile`, `mesh`, `guard`, `approve`, `deny`, `service` (systemd/launchd renderer), `doctor` | `clap 4.5`, `tracing`, `tracing-subscriber` | `main()`, `CliArgs`, `DaemonOrchestrator` |
| 10 | **`saif-bot-conformance`** | Harness uji deterministik: `.jsonl` golden oracle cases + test E2E mock `agy`/`claude`/`codex`, pipe test `saif-acp`, simulasi 3-node Tailscale mesh, uji isolasi rahasia & patch denial | `tempfile`, `tokio`, `serde_json`, seluruh crate internal | `tests/golden_replay.rs`, `tests/fallback_e2e.rs`, `tests/mesh_migration_e2e.rs`, `tests/guard_security_e2e.rs` |

---

## 5. Spesifikasi Protokol & Data Model

### 5.1 Skema SQLite WAL (`~/.saif-bot/state.db`)

Setiap node menjalankan SQLite lokal dalam mode `WAL` (`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`) dengan `rusqlite` `bundled` + `FTS5`.

```sql
CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    hostname TEXT NOT NULL,
    magic_dns TEXT NOT NULL,
    tailscale_ip TEXT NOT NULL,
    os TEXT NOT NULL,                  -- 'linux' | 'macos' | 'windows'
    total_ram_mb INTEGER NOT NULL,
    avail_ram_mb INTEGER NOT NULL,
    active_sessions INTEGER NOT NULL DEFAULT 0,
    max_sessions INTEGER NOT NULL DEFAULT 3,
    status TEXT NOT NULL,              -- 'online' | 'degraded' | 'offline'
    last_heartbeat_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS login_profiles (
    profile_id TEXT PRIMARY KEY,       -- contoh: 'agy-01-ridlo', 'claude-01', 'saif-local'
    harness TEXT NOT NULL,             -- 'agy' | 'claude' | 'codex' | 'saif_acp'
    label TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(node_id),
    capsule_dir TEXT NOT NULL,         -- path root kapsul terisolasi
    priority_rank INTEGER NOT NULL DEFAULT 100,
    max_concurrent INTEGER NOT NULL DEFAULT 1,
    active_leases INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL,               -- 'active' | 'soft_limited' | 'parked_cooldown' | 'auth_expired' | 'disabled'
    cooldown_until INTEGER,            -- epoch secs saat state='parked_cooldown'
    last_error TEXT,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    profile_id TEXT NOT NULL REFERENCES login_profiles(profile_id) ON DELETE CASCADE,
    group_name TEXT NOT NULL,
    bucket_id TEXT NOT NULL,
    bucket_name TEXT NOT NULL,
    window_label TEXT NOT NULL,
    remaining_fraction REAL NOT NULL,  -- 0.0 .. 1.0 (dari `agy usage --json`)
    reset_time TEXT,                   -- ISO-8601
    captured_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    thread_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    repo_root TEXT NOT NULL,
    worktree_path TEXT NOT NULL,
    branch_name TEXT NOT NULL,
    base_commit_sha TEXT NOT NULL,
    allocated_port INTEGER,
    owner_node_id TEXT NOT NULL REFERENCES nodes(node_id),
    active_profile_id TEXT REFERENCES login_profiles(profile_id),
    harness TEXT NOT NULL,
    external_session_id TEXT,          -- sessionId dari ACP / Claude / Codex
    inbox_state TEXT NOT NULL,         -- 'needs_you' | 'working' | 'done' | 'idle'
    mode_preference TEXT NOT NULL DEFAULT 'chat', -- 'chat' | 'terminal'
    pty_socket_path TEXT,
    migrated_to_node TEXT,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS turns (
    turn_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    profile_id TEXT NOT NULL,
    harness TEXT NOT NULL,
    user_prompt TEXT NOT NULL,         -- sudah melewati secret redaction jika perlu
    status TEXT NOT NULL,              -- 'running' | 'fallback_handoff' | 'completed' | 'cancelled' | 'failed'
    fallback_count INTEGER NOT NULL DEFAULT 0,
    checkpoint_summary TEXT,
    stop_reason TEXT,
    started_at INTEGER NOT NULL,
    finished_at INTEGER,
    UNIQUE(thread_id, seq)
);

CREATE TABLE IF NOT EXISTS turn_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    turn_id TEXT NOT NULL REFERENCES turns(turn_id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL,
    event_kind TEXT NOT NULL,          -- 'text_delta' | 'thinking_delta' | 'tool_call' | 'tool_result' | 'fallback' | 'approval'
    payload_json TEXT NOT NULL,        -- wajib lolos redact_sensitive_text sebelum insert
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS diff_annotations (
    annotation_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    file_path TEXT NOT NULL,
    hunk_header TEXT NOT NULL,
    old_line INTEGER,
    new_line INTEGER,
    line_side TEXT NOT NULL,           -- 'add' | 'del' | 'context'
    comment TEXT NOT NULL,
    dispatched_turn_id TEXT REFERENCES turns(turn_id),
    status TEXT NOT NULL,              -- 'draft' | 'sent' | 'resolved'
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id) ON DELETE CASCADE,
    kind TEXT NOT NULL,                -- 'tool_exec' | 'git_push' | 'pr_create' | 'move_thread'
    summary TEXT NOT NULL,             -- max 512 chars, ter-redaksi
    payload_json TEXT NOT NULL,
    status TEXT NOT NULL,              -- 'pending' | 'approved' | 'denied' | 'expired'
    resolved_via TEXT,                 -- 'pwa' | 'tui' | 'telegram' | 'cli'
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    resolved_at INTEGER
);

CREATE TABLE IF NOT EXISTS push_subscriptions (
    sub_id TEXT PRIMARY KEY,
    endpoint TEXT NOT NULL UNIQUE,
    p256dh TEXT NOT NULL,
    auth_secret TEXT NOT NULL,
    device_label TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_sent_at INTEGER
);

CREATE TABLE IF NOT EXISTS thread_migrations (
    migration_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(thread_id),
    from_node_id TEXT NOT NULL,
    to_node_id TEXT NOT NULL,
    patch_sha256 TEXT NOT NULL,
    patch_bytes INTEGER NOT NULL CHECK (patch_bytes < 52428800), -- strict < 50 MiB
    state TEXT NOT NULL,               -- 'prepared' | 'transferred' | 'committed' | 'rolled_back'
    created_at INTEGER NOT NULL
);

-- FTS5 index untuk pencarian riwayat thread & turn (cutoff preview 8,192 chars)
CREATE VIRTUAL TABLE IF NOT EXISTS turns_fts USING fts5(
    thread_id UNINDEXED,
    turn_id UNINDEXED,
    searchable_text,
    tokenize = 'trigram'
);
```

### 5.2 Kapsul `LoginProfile`, Pembaca Kuota, & State Machine Account Fallback

#### Struktur Direktori Kapsul di Disk

Satu host berbagi **1 binary global** (`/home/ridlo/.local/bin/agy`, `claude`, `codex`, `saif-acp`), sedangkan state otentikasi dan riwayat diisolasi per profil di `~/.saif-bot/capsules/<profile_id>/`:

```text
~/.saif-bot/capsules/agy-01/
├── .profile.json                 # metadata harness, node_id, priority_rank, max_concurrent
├── gemini/                       # dilewatkan ke `--gemini-dir`
│   ├── antigravity-cli/          # dilewatkan ke `--app-data-dir` (OAuth token, conversations, logs terisolasi!)
│   └── config/                   # direktori ringan berisi symlink ke shared brain
│       ├── skills -> /home/ridlo/.gemini/config/skills
│       └── mcp_config.json -> /home/ridlo/.gemini/config/mcp_config.json
└── home/                         # HOME wrapper untuk `agy usage --json`
    └── .gemini -> ../gemini
```

- **Guard Login Headless:** Saat operator menjalankan `saif-bot profile login agy-01`, `saif-bot` mengeksekusi `agy acp --login --gemini-dir <capsule>/gemini --app-data-dir <capsule>/gemini/antigravity-cli` dengan `BROWSER=true` + interceptor stdout/stderr untuk menangkap URL OAuth Google agar dapat dibuka dari laptop/HP operator tanpa memerlukan X11/display server di VPS.
- **Polling Kuota Terverifikasi:** `agy usage --json` mengembalikan `command.data.groups[].buckets[]` dengan field `id`, `name`, `window`, `remaining_fraction` (`0.0`..`1.0`), dan `reset_time`, serta `usage.{input_tokens, output_tokens, thinking_tokens, cache_read_tokens, total_tokens}`. Karena `agy usage` tidak menerima `--gemini-dir`, poller menjalankan `HOME=<capsule>/home agy usage --json` (atau mengirim `/usage` pada ACP aktif). Catatan edge case terverifikasi: `remaining_fraction` dapat berupa bilangan bulat `1` atau float (wajib validasi `is_finite()` & rentang `0.0..=1.0`), dan `reset_time = "1970-01-01T00:00:00Z"` menandakan bucket penuh/belum aktif (diperlakukan sebagai `None`, bukan cooldown kedaluwarsa).

#### State Machine Account Fallback & Mid-Turn Handoff

```mermaid
stateDiagram-v2
    [*] --> Active: Quota healthy and OAuth valid
    Active --> SoftLimited: remaining_fraction <= 0.10
    SoftLimited --> Active: Quota reset timer elapsed
    Active --> ParkedCooldown: HTTP 429 or MODEL_CAPACITY_EXHAUSTED
    SoftLimited --> ParkedCooldown: HTTP 429 or Quota 0.0
    ParkedCooldown --> Active: Cooldown elapsed and healthcheck pass
    Active --> AuthExpired: HTTP 401 or OAuth revoked
    SoftLimited --> AuthExpired: HTTP 401 or OAuth revoked
    AuthExpired --> Active: Operator completes profile login
    Active --> HotSwapped: 1-tap swap via PWA, TUI, or Telegram
    HotSwapped --> Active: Previous lease released cleanly
```

**Protokol Mid-Turn Fallback (Agy #01 -> Agy #02 -> ... -> Claude -> Codex -> `saif-acp`):**
1. Selama turn berjalan, `FallbackExecutor` mempertahankan *ring buffer* langkah turn aktif (`prompt_awal`, `tool_calls_selesai`, `diff_worktree_terkini`, `partial_assistant_output`).
2. Jika stream mengembalikan pola rate-limit/kapasitas terverifikasi (`429`, `RESOURCE_EXHAUSTED`, `MODEL_CAPACITY_EXHAUSTED`, `PREFILL_QUEUE_OVERLOADED`, atau kuota habis), akun sumber segera ditandai `ParkedCooldown` dengan `cooldown_until = reset_time` (atau exponential backoff berbatas `120s..1800s` jika header reset absen).
3. `VaultStore` memilih kandidat terbaik berikutnya berdasarkan:
   - `state IN ('active', 'soft_limited')` dan `active_leases < max_concurrent`
   - Urutan `FallbackChainPolicy` (`agy` kapsul lain -> `claude` -> `codex` -> `saif-acp`)
   - Node saat ini terlebih dahulu sebelum mengevaluasi offload ke peer node jika kebijakan mesh mengizinkan.
4. `FallbackExecutor` melakukan *checkpoint* `turns.status = 'fallback_handoff'`, menyusun *continuation prompt* ringkas berisi tujuan asli + ringkasan *tool side-effect* yang sudah terekam + `git status --short` worktree, lalu membuka turn lanjutan pada kapsul baru dan memancarkan event `WsServerEvent::FallbackHandoff` ke PWA & TUI.
5. **1-Tap Hot-Swap Manual:** Ketika user menekan *Hot-Swap* di PWA/TUI atau mengirim `/swap <thread> <profile>`, daemon menunggu batas aman tool call (atau membatalkan turn aktif via `session/cancel`), melepaskan lease lama, dan mengikat `threads.active_profile_id` ke kapsul baru pada worktree yang sama.

### 5.3 RAM-Aware Admission Control & MCP Hygiene (`SaifGuard`)

`SaifGuard` memindahkan kecerdasan `/home/ridlo/.gemini/config/scripts/mcp_audit.py` ke dalam Rust murni tanpa ketergantungan Python di runtime, dikombinasikan dengan pembacaan `/proc/meminfo` (Linux) / `sysctl` (macOS):

1. **Inspeksi RAM Host:** Membaca `MemTotal`, `MemAvailable`, dan `SwapFree` dari `/proc/meminfo` sebelum setiap spawn.
2. **Audit Konfigurasi & Proses MCP Live:**
   - Memindai `~/.gemini/config/mcp_config.json` (dan config harness spesifik) serta mengklasifikasikan setiap server menjadi:
     - `RemoteHttp` (`url` terisi): estimasi `0 MB` lokal per sesi.
     - `NativeOrPython` (binary native / python script): estimasi `20 MB` per sesi.
     - `NpxWrapper` (`npx` / `npm exec`): estimasi **`140 MB`** per sesi paralel (`high_parallel_multiplier`; terbukti `161.8 MB` RSS di host live saat audit).
   - Memindai `/proc/<pid>/statm` + `/proc/<pid>/cmdline` untuk mendeteksi proses MCP yatim/duplikat (`legacy_npx_duplicate`) dan total `live_mcp_rss_mb`.
3. **Formula Admission Deterministik:**
   ```text
   projected_rss_mb = harness_base_mb(harness) + mcp_session_est_mb(profile)
   # Baseline terukur: agy full ~500-750 MB (base+state), agy slim ~320 MB, claude ~350 MB, codex ~220 MB, saif-acp ~25 MB
   margin_mb = mem_available_mb - projected_rss_mb
   ```
   - Jika `margin_mb >= safety_reserve_mb` (default `1,024 MB`): **`AdmitLocal`** (atau **`AdmitSlimMcp`** dengan menonaktifkan server `NpxWrapper` saat `margin_mb < 1,536 MB` jika mode slim diizinkan).
   - Jika `margin_mb < safety_reserve_mb`:
     - Jika ada peer Tailscale di `nodes` dengan `avail_ram_mb - projected_rss_mb >= safety_reserve_mb` dan repo tersedia/dapat disinkronkan: **`OffloadRemote(target_node_id)`**.
     - Jika seluruh node penuh: **`RejectBackpressure`** (mengembalikan error terstruktur + saran masuk antrean atau fallback ke `saif-acp` berjejak RAM rendah `~25 MB`).

### 5.4 Persistent PTY Multiplexer, Dual-Mode UI, & Inbox State Detector

- **PTY Supervisor & Unix Socket IPC:** Setiap thread yang menggunakan atau mendukung terminal interaktif menjalankan child process di dalam `portable-pty` (`0.8`) pada task supervisor yang terikat pada daemon `saif-bot`, mengekspos Unix domain socket `~/.saif-bot/run/<thread_id>.sock` (untuk attach lokal zero-overhead dari `saif-bot tui`) serta *bridge* WebSocket di `saif-bot-web`.
- **Replay Buffer & Resize Sinkron:** Output PTY mengalir ke `TerminalScreenBuffer` (VT100/CSI cell grid + scrollback ring buffer `256 KiB`), dan menerima frame kendali resize `\x1b[RESIZE:<cols>;<rows>]` (selaras dengan kontrak `saif-agent`). Saat PWA di-refresh atau SSH reconnect, daemon langsung mengirim *snapshot screen grid* + tail scrollback sehingga tampilan terminal pulih seketika tanpa kehilangan proses.
- **Perpindahan Mulus Chat UI <-> Raw Terminal:**
  - Untuk harness terstruktur (`agy acp`, `claude --output-format stream-json`, `codex exec --json`, `saif-acp`), UI default merender *Chat Cards* (thinking, text delta, tool call).
  - Operator dapat menekan toggle **Chat <-> Terminal** untuk berinteraksi langsung dengan PTY sesi yang sama (misal menjawab prompt TUI interaktif, melihat progres command lokal di worktree, atau inspeksi debug) tanpa membuat thread baru.
- **Inbox State Detector (`InboxState`):**
  - `NeedsYou`: Ada `approval_requests` status `pending`, *prompt interaktif* menunggu input di PTY (`[y/N]`, password/OAuth prompt, idle `> 2s` pada baris input), atau `AuthExpired`.
  - `Working`: Turn ACP aktif menerima token/event atau PTY aktif menerima output / ada child process sibuk di worktree.
  - `Done`: Turn terakhir selesai (`stopReason = end_turn`), exit code `0`, dan belum dibaca operator di UI.
  - `Idle`: Tidak ada turn aktif dan hasil terakhir sudah diakui operator.

### 5.5 Git Worktree Isolation, Port Allocator, & Diff Annotation

1. **Lifecycle Worktree:** Saat thread dibuat untuk repo `R`:
   - `WorktreeManager` membuat cabang `saif/<thread_slug>` pada `~/.saif-bot/worktrees/<repo_hash>/<thread_id>` dari `base_commit_sha`.
   - `PortAllocator` menetapkan rentang 10 port unik (misal `41000..41009`) dan menyuntikkan `SAIF_PORT_BASE`, `PORT`, `SAIF_WORKTREE_ID` ke env sesi.
2. **Unified Diff & Line Annotation Protocol:**
   - `saif-bot-git` mengeksekusi `git diff HEAD` (plus file untracked non-ignored) menjadi struktur `UnifiedDiff { files: Vec<DiffFile> }` dengan koordinat persis `(file_path, hunk_header, old_line, new_line, line_side)`.
   - Operator dapat mengetuk baris mana saja di PWA atau TUI untuk menulis `DiffAnnotation`.
   - Saat operator mengirim "Kirim Anotasi ke Agen", `saif-bot` merakit prompt terstruktur:
     ```xml
     <diff_review thread_id="..." worktree_branch="...">
       <comment file="src/auth.rs" hunk="@@ -42,6 +42,9 @@" new_line="45">
         Gunakan constant-time compare di sini, jangan `==` langsung.
       </comment>
     </diff_review>
     ```
     dan langsung mengirimkannya sebagai turn berikutnya ke agen aktif.
3. **Commit / Push / PR Flow:** Tombol di PWA/TUI tidak pernah menjalankan `git push` atau `gh pr create` secara diam-diam; aksi tersebut membangkitkan `approval_requests` (`git_push` / `pr_create`) dengan ringkasan diff & target branch yang harus di-ACC oleh operator.

### 5.6 Tailscale Mesh RPC, `delegate_task`, & `Move Thread` Protocol

- **Discovery Periodik:** Setiap `15s` (atau saat trigger manual), `TailscaleDiscovery` menjalankan `tailscale status --json` untuk menyegarkan tabel `nodes` (Tailscale IPv4 `100.x.x.x`, IPv6 `fd7a:...`, MagicDNS host `<name>.tail55b8e3.ts.net`, status `Online`, dan latency ping bila diaktifkan).
- **Transport & Autentikasi Mesh:**
  - Setiap node menjalankan listener `saif-bot-mesh` khusus pada IP `tailscale0` (`100.x.x.x:7420`, bukan `0.0.0.0`).
  - Setiap RPC HTTP/2 + JSON-RPC ditandatangani dengan *cluster shared key* HMAC-SHA256 + Ed25519 node identity (`X-Saif-Node`, `X-Saif-Timestamp`, `X-Saif-Nonce`, `X-Saif-Signature`), divalidasi anti-replay window `+-30 detik`, ditambah verifikasi bahwa IP sumber berasal dari peer terdaftar di `tailscale status --json`.
- **Cross-Node `delegate_task`:**
  - Ketika thread utama mendelegasikan subtask ke node lain (`delegate_task(target_node | auto, harness, prompt)`), `DelegateScheduler` menghitung skor node:
    - `MemAvailable - projected_rss_mb` (bobot terbesar)
    - Ketersediaan kapsul `LoginProfile` yang `active` pada harness yang diminta
    - Keberadaan clone git repo target di node tujuan (`warm_repo = true`)
  - Subtask mengembalikan `thread_id` anak di node tujuan dan menyalurkan event ringkasan kembali ke thread induk.
- **`Move Thread` (Migrasi Live Antar-Node Tailscale):**
  1. **Lock & Checkpoint:** Node sumber menghentikan/mem-pause turn aktif dan mengunci thread dalam status `migrating`.
  2. **Export Bundle Aman (`< 50 MB`):** `saif-bot-git` membuat bundel terkompresi (`zstd`/`gzip`) berisi:
     - `thread_snapshot.json` (metadata thread, riwayat turn & event yang sudah ter-redaksi, `diff_annotations`)
     - `base_commit_sha` & `remote_origin_url`
     - `uncommitted.patch` + daftar file untracked yang diizinkan
     - **Filter Penolakan Wajib (Fail-Closed):** Semua path yang cocok dengan `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `*credentials*`, `antigravity-oauth-token`, `target/`, `node_modules/`, atau melebihi batas total `50 MiB` (`52,428,800` bytes) otomatis diblokir dan dilaporkan ke operator.
  3. **Transfer & Commit Atomik:**
     - Node tujuan menerima bundel via Tailscale Mesh RPC, memverifikasi SHA-256 patch, memastikan repo memiliki `base_commit_sha` (fetch jika perlu), membuat worktree baru, mengaplikasikan `uncommitted.patch`, dan meng-hydrate SQLite lokal.
     - Setelah node tujuan mengembalikan `Committed { remote_thread_id }`, node sumber menandai thread lokal `migrated_to_node = to_node_id` (read-only/parked) dan UI PWA/TUI otomatis mengarahkan WebSocket klien ke node pemilik baru.

### 5.7 Tiga Permukaan Kendali & Keamanan Redaksi

1. **Embedded Mobile-First PWA (`saif-bot-web` + `saif-bot-pwa`):**
   - Diekspos ke tailnet secara privat menggunakan `tailscale serve --bg https+insecure://127.0.0.1:7421` (atau HTTP lokal yang diterminasi TLS otomatis oleh Tailscale untuk `https://<node>.tail55b8e3.ts.net`), sehingga **aman di iOS Safari & Android Chrome** untuk instalasi PWA (*Add to Home Screen*) dan **Standard Web Push (VAPID, iOS 16.4+)** tanpa membuka port ke internet publik.
   - Autentikasi akses PWA: Bearer token / Passkey session + header identitas Tailscale (`Tailscale-User-Login` bila melewati `tailscale serve`) dengan CSP ketat (`default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; ...`).
   - Fitur mobile kunci: *Inbox badge* (`NeedsYou` prioritas teratas), *1-tap hot-swap* dropdown kapsul dengan indikator sisa % kuota, *Chat <-> Terminal* toggle dengan virtual keyboard toolbar (`Ctrl+C`, `Esc`, `Tab`, `Arrows`), *Diff viewer* + *line annotation composer*, dan tombol `/approve` / `/deny`.
2. **Native SSH TUI (`saif-bot-tui`):**
   - Kompilasi statis di dalam binary `saif-bot` (`saif-bot tui`), cold start `< 10 ms`, menggunakan `ratatui 0.30` + `crossterm 0.28`, mendukung navigasi keyboard Vim-style (`j`/`k`, `Tab`, `Enter`, `a`/`d` untuk approve/deny, `s` untuk hot-swap, `m` untuk Move Thread).
3. **Telegram Inline Approval Cards (`saif-bot-web`):**
   - Digunakan sebagai kanal notifikasi & darurat saat sinyal seluler tipis untuk merender pesan ringkas (ter-redaksi `redact_sensitive_text`) dengan inline keyboard `[Approve] [Deny] [Details]`, plus command `/status`, `/approve <id>`, `/deny <id>`, `/swap <thread> <profile>`.
   - Seluruh interaksi Telegram hanya mengizinkan `TELEGRAM_ALLOWED_CHAT_IDS` terverifikasi dan mencatat audit trail ke `approval_requests`.
   - Kontrak WS/JSON-RPC di `saif-bot-core` tetap terstandar & agnostik transport sehingga klien native opsional (mis. SwiftUI Dynamic Island di masa depan) dapat berlangganan event `InboxState` & `ApprovalRequired` secara langsung.

### 5.8 Kontrak JSON-RPC / WebSocket & Distribusi Topologi Kapsul

#### Kontrak Event & Command Terstandar (`saif-bot-core::rpc`)

Seluruh permukaan (`saif-bot-pwa`, `saif-bot-tui`, klien Telegram adapter, serta calon klien SwiftUI) berbagi skema frame JSON berikut di atas `/ws` atau Unix socket lokal:

- **Client -> Daemon (`WsClientFrame`):**
  - `thread.create { repo_root, title, harness, profile_id? }`
  - `turn.send { thread_id, prompt, annotations? }`
  - `turn.cancel { thread_id }`
  - `pty.input { thread_id, bytes_b64 }` & `pty.resize { thread_id, cols, rows }`
  - `profile.swap { thread_id, target_profile_id }`
  - `approval.resolve { approval_id, decision: "approve" | "deny" }`
  - `thread.move { thread_id, target_node_id }`
  - `git.action { thread_id, action: "commit" | "push" | "pr", message? }`
- **Daemon -> Client (`WsServerEvent`):**
  - `inbox.snapshot { threads: Vec<ThreadSummary> }`
  - `turn.delta { thread_id, turn_id, kind: "text" | "thinking" | "tool_call" | "tool_result", payload }`
  - `pty.snapshot { thread_id, grid, scrollback_b64 }` & `pty.chunk { thread_id, bytes_b64 }`
  - `fallback.handoff { thread_id, from_profile, to_profile, reason, cooldown_until }`
  - `approval.required { approval_id, thread_id, kind, summary, expires_at }`
  - `guard.advisory { node_id, mem_available_mb, live_mcp_rss_mb, decision }`

#### Topologi Kapsul & Risk Mitigation Matriks

- **Distribusi Kapsul Sehat:** `3–5` kapsul `LoginProfile` per node Tailscale dengan batas `max_concurrent = 1` per kapsul aktif dan `max_sessions` per node disesuaikan dengan `floor((MemTotal_MB - 1536) / 600)` (contoh di `saif-group` `7,623 MiB`: aman di `<= 4–5` sesi `agy` slim atau `2–3` sesi `agy` penuh dengan MCP `npx`, atau puluhan sesi `saif-acp` `~25 MB`).

| Risiko Operasional | Mitigasi Arsitektural Terikat |
|---|---|
| *OOM Kill* akibat parallel `npx` MCP | `SaifGuard` memindai RSS live `/proc/<pid>` dan menawarkan `AdmitSlimMcp` atau `OffloadRemote` ke node longgar (mis. `gmktec` / `macmini` / `pc-desktop`) |
| Kebocoran rahasia saat `Move Thread` | Fail-closed pathspec & `redact_sensitive_text`; blokir total `.env*`, key files, `antigravity-oauth-token`, dan patch `>= 50 MiB` |
| *Split-brain* saat migrasi thread | Lease transfer atomik (`migrating` -> `committed` -> `migrated_to_node`); node asal menjadi read-only |
| Hang `agy acp --login` di headless VPS | Injeksi paksa `BROWSER=true` dan ekstraksi URL OAuth ke UI PWA / CLI operator |

---

## 6. Roadmap Implementasi Bertahap (Wave 1 – Wave 5), Proof Commands, & Conformance Suite

### Peta Wave Pengiriman

| Wave | Fokus & Scope | Crate Target | Kriteria Selesai (*Done Means*) |
|---|---|---|---|
| **Wave 1: Core, Vault & Guard Foundation** | Domain models, `SecretScope` + `redact_sensitive_text`, SQLite WAL + FTS5, kapsul `LoginProfile` + symlink `~/.gemini/config/{skills,mcp_config.json}`, parser `agy usage --json`, **`SaifGuard`** (`/proc/meminfo` + audit RSS MCP), & skeleton CLI `saif-bot guard` / `profile` | `saif-bot-core`, `saif-bot-vault`, `saif-bot-runtime` (guard), `saif-bot-cli` | `saif-bot guard` membaca RAM & RSS MCP host secara akurat; unit tests redaction, capsule isolation, dan fallback FSM lulus 100% |
| **Wave 2: Multi-Harness Runtime, PTY Mux, & Git Worktree** | `HarnessAdapter` (`agy acp`, `claude`, `codex`, `saif-acp`), `BROWSER=true` login guard, Persistent PTY Multiplexer + Unix socket IPC + VT100 `TerminalScreenBuffer`, Mid-Turn Fallback Executor, `InboxState` detector, `git worktree` + port allocator + diff parser & annotation | `saif-bot-runtime`, `saif-bot-git`, `saif-bot-cli` | E2E mock ACP & PTY disconnect/reconnect mempertahankan sesi hidup; mid-turn `429` berpindah mulus ke kapsul berikutnya; diff annotation menghasilkan `<diff_review>` valid |
| **Wave 3: Control Surfaces (Web, WASM PWA, TUI, Telegram)** | Server `axum` WS/REST, Web Push VAPID (RFC 8291/8292), `saif-bot-pwa` (`wasm32-unknown-unknown` ter-embed), toggle *Chat <-> Terminal*, 1-tap hot-swap, `ratatui` TUI (`saif-bot tui`), & Telegram inline approval cards | `saif-bot-web`, `saif-bot-pwa`, `saif-bot-tui`, `saif-bot-cli` | `saif_bot_pwa.wasm` terkompilasi & identik ABI-nya saat di-embed ke `saif-bot-web`; UI TUI & Web menerima event `ApprovalRequired` dan menyelesaikannya end-to-end |
| **Wave 4: Tailscale Mesh RPC, `delegate_task`, & `Move Thread`** | Auto-discovery `tailscale status --json`, `saif-bot-mesh` RPC bertanda tangan HMAC/Ed25519 di atas `100.x.x.x`, penjadwalan `OffloadRemote` & `delegate_task`, serta protokol atomik `Move Thread` (`< 50 MB`, blokir `.env`/secrets) | `saif-bot-mesh`, `saif-bot-web`, `saif-bot-cli` | Simulasi 3-node mesh memindahkan thread + patch git antar-daemon, memverifikasi penolakan `.env`, dan meng-update owner di SQLite tanpa split-brain |
| **Wave 5: Conformance Suite, Hardening, & Binary Release** | Golden vector `.jsonl` (`saif-bot-conformance`), zero-stub/zero-warning audit, benchmark cold-start & ukuran binary static release (`~12–16 MB`), systemd/launchd service unit renderer, integrasi `tailscale serve` | `saif-bot-conformance`, seluruh workspace | Seluruh proof command lulus (`0` failures, `0` warnings, `0` stubs) & uji integrasi terhadap `saif-acp` `0.1.3` asli |

### Proof Commands Wajib (Verification Gate Sebelum Claim Done)

Setiap perubahan crate wajib melewati seluruh gerbang verifikasi berikut (dengan `PATH="$HOME/.cargo/bin:$PATH"`):

```bash
# 1. Formatting & Strict Linting (Zero Warnings)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings

# 2. Zero Stubs & Unimplemented Guard
! grep -rn --include="*.rs" -E "todo!|unimplemented!" crates/

# 3. Build WASM PWA & Verifikasi Byte Parity Asset
cargo build --manifest-path crates/saif-bot-pwa/Cargo.toml \
  --target wasm32-unknown-unknown --release
sha256sum crates/saif-bot-pwa/target/wasm32-unknown-unknown/release/saif_bot_pwa.wasm \
  crates/saif-bot-web/assets/saif_bot_pwa.wasm

# 4. Seluruh Unit Tests, Integration Tests, & Golden Conformance Suite
cargo test --workspace

# 5. Release Static Binary Check (Target ~12-16 MB)
cargo build --release --bin saif-bot
ls -lh target/release/saif-bot
./target/release/saif-bot --version
```

### Struktur Conformance Suite (`saif-bot-conformance`)

- `conformance/cases/secret_redaction.jsonl`: Vektor uji redaksi token OAuth, API keys, DB URI, CLI flags (`--token`, `--api-key`), dan penolakan patch `.env*`/`*.pem`.
- `conformance/cases/quota_and_fallback.jsonl`: Replay JSON `agy usage --json` + skenario transisi `Active -> SoftLimited -> ParkedCooldown -> Active` dan fallback berantai lintas 4 harness.
- `conformance/cases/admission_guard.jsonl`: Vektor perhitungan `/proc/meminfo` + estimasi `npx-wrapper` (`140 MB`) vs `native` (`20 MB`) vs `remote-http` (`0 MB`).
- `conformance/cases/pty_vt100_replay.jsonl`: Stream CSI/VT100 terpotong antar-frame dan verifikasi konsistensi grid `TerminalScreenBuffer` + `\x1b[RESIZE:<cols>;<rows>]`.
- `conformance/cases/diff_annotations.jsonl`: Parsing hunk unified diff & serialisasi `<diff_review>` tanpa pergeseran nomor baris.
- **Integrasi E2E Live:** Replay koneksi stdio nyata terhadap binary `saif-acp` lokal dan simulasi multi-node TCP loopback untuk `Move Thread`.

---

## 7. Open Decisions untuk di-ACC Ridlo

Sebelum membuat repository GitHub, menginisiasi `Cargo.toml`, atau menulis baris kode Rust pertama, keputusan arsitektural berikut memerlukan ACC eksplisit dari Ridlo:

1. **Visibilitas & Lisensi Repository GitHub (`ridloabelian/saif-bot`) — `[ACCEPTED: Opsi A]`**
   - **Opsi A (Direkomendasikan — ACCEPTED):** **Public + Lisensi `MIT`** — selaras dengan `saif-agent` (`MIT`), `t3code` (`MIT`), `orca` (`MIT`), dan `edge-pulse`; memudahkan showcase ekosistem SAIF publik sementara seluruh konfigurasi node/kapsul lokal tetap berada di `~/.saif-bot/` (di luar repo).
   - **Opsi B:** **Public + Lisensi `Apache-2.0`** — selaras dengan `Codync` dan `Herdr` apabila ingin menyertakan perlindungan paten eksplisit `Apache-2.0`.
   - **Opsi C:** **Private dulu hingga Wave 3/4 selesai**, baru dibuka Public saat binary MVP & Conformance Suite stabil.

2. **Nama Binary CLI Utama & Konvensi State Directory — `[ACCEPTED: Opsi A]`**
   - **Opsi A (Direkomendasikan — ACCEPTED):** Binary **`saif-bot`** dengan optional shell alias `sb`, dan state home **`~/.saif-bot`** (override via `SAIF_BOT_HOME`) agar terisolasi bersih dari `~/.saif` milik `saif-agent`.
   - **Opsi B:** Binary **`saif-fleet`** (menekankan posisi Pilar 5) dengan subcommand `saif-fleet tui`, `saif-fleet daemon`, dst.

3. **Prioritas Eksekusi Wave 1 & Arsitektur `saif-bot-pwa` — `[ACCEPTED: Opsi A]`**
   - **Opsi A (Direkomendasikan — ACCEPTED):** **Vertical Slice Single-Node Terlebih Dahulu (Wave 1 -> Wave 2 -> Wave 3 -> Wave 4 Mesh)** — memastikan fondasi kapsul `LoginProfile`, `SaifGuard` RAM/MCP, PTY Mux, fallback chain, `git worktree`, dan PWA/TUI rock-solid di `saif-group` sebelum mengaktifkan *cross-node* `Move Thread` di Wave 4; sedangkan `saif-bot-pwa` menggunakan pola **`saif-web-ui`** (`wasm32-unknown-unknown` tanpa `node_modules`/Vite + thin Service Worker JS untuk Push API & DOM events).
   - **Opsi B:** **Mesh-First sejak Wave 1** — membangun `saif-bot-mesh` & `saif-bot-vault` paralel sejak hari pertama agar node `gmktec` dan `vps-sg-1` langsung terhubung saat daemon pertama lahir.
   - **Opsi C:** Menggunakan framework Rust frontend (`Leptos` CSR / `Dioxus` WASM) untuk `saif-bot-pwa` alih-alih WASM FFI ultra-ramping (trade-off: ukuran `.wasm` naik dari `~250 KB` menjadi `~1.5–3 MB`, memengaruhi target ukuran total binary `12–16 MB`).

4. **Port Default Control Plane & Strategi Auth PWA — `[ACCEPTED: Opsi A]`**
   - **Opsi A (Direkomendasikan — ACCEPTED):** Mesh RPC di **`100.x.x.x:7420`** (khusus interface `tailscale0`), Web/PWA lokal di **`127.0.0.1:7421`** diekspos via `tailscale serve`, dengan auth **Tailscale Identity Header + Session Passkey/Bearer Token** (`0600` di `~/.saif-bot/.env`).
   - **Opsi B:** Port khusus lain sesuai preferensi topologi firewall host lain (misal `gmktec` / `omniroute`).
