/// Embedded Pure-Rust `wasm32-unknown-unknown` PWA binary (`saif_bot_pwa.wasm`).
pub const PWA_WASM_BYTES: &[u8] = include_bytes!("../assets/saif_bot_pwa.wasm");

pub const DASHBOARD_CSP: &str = "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss:; img-src 'self' data:";

pub const MANIFEST_JSON: &str = r###"{
  "name": "saif-bot Fleet Control",
  "short_name": "saif-bot",
  "start_url": "/",
  "display": "standalone",
  "background_color": "#0b111a",
  "theme_color": "#0b111a",
  "orientation": "portrait"
}"###;

pub const SERVICE_WORKER_JS: &str = r###"self.addEventListener('push', (event) => {
  let payload = { title: 'saif-bot', body: 'Attention required', thread_id: '' };
  try {
    if (event.data) payload = JSON.parse(event.data.text());
  } catch (_) {}
  event.waitUntil(
    self.registration.showNotification(payload.title || 'saif-bot', {
      body: payload.body || 'Action required',
      tag: payload.thread_id || 'saif-bot',
      data: payload
    })
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(
    clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
      if (list.length > 0) return list[0].focus();
      return clients.openWindow('/');
    })
  );
});
"###;

pub const INDEX_HTML: &str = r###"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover" />
  <meta name="theme-color" content="#0b111a" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <title>saif-bot Control Plane</title>
  <style>
    :root { --bg:#0b111a; --card:#131b27; --border:#253142; --fg:#e6edf3; --muted:#8b9bb0; --accent:#38bdf8; --warn:#f59e0b; --danger:#ef4444; --ok:#22c55e; }
    * { box-sizing:border-box; }
    body { margin:0; padding:12px; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; background:var(--bg); color:var(--fg); font-size:13px; }
    header { display:flex; align-items:center; justify-content:space-between; gap:8px; flex-wrap:wrap; border-bottom:1px solid var(--border); padding-bottom:10px; margin-bottom:12px; }
    .row { display:flex; gap:8px; flex-wrap:wrap; align-items:center; }
    button, select, input, textarea { background:var(--card); color:var(--fg); border:1px solid var(--border); border-radius:6px; padding:7px 10px; font:inherit; }
    button.primary { border-color:var(--accent); color:var(--accent); }
    button.ok { border-color:var(--ok); color:var(--ok); }
    button.danger { border-color:var(--danger); color:var(--danger); }
    .grid { display:grid; grid-template-columns:280px 1fr; gap:12px; }
    @media (max-width: 780px) { .grid { grid-template-columns:1fr; } }
    .panel { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:10px; }
    .item { border:1px solid var(--border); border-radius:6px; padding:8px; margin-bottom:6px; cursor:pointer; }
    .item.active { border-color:var(--accent); }
    .badge { display:inline-block; padding:2px 6px; border-radius:4px; font-size:11px; border:1px solid var(--border); }
    .badge.needs_you { border-color:var(--warn); color:var(--warn); }
    .badge.working { border-color:var(--accent); color:var(--accent); }
    .badge.done { border-color:var(--ok); color:var(--ok); }
    pre { background:#060a10; border:1px solid var(--border); border-radius:6px; padding:10px; overflow:auto; max-height:360px; white-space:pre-wrap; margin:8px 0; }
    .vkbd { display:flex; gap:6px; flex-wrap:wrap; margin-top:6px; }
  </style>
</head>
<body>
  <header>
    <div class="row">
      <strong>saif-bot</strong>
      <span id="wasmBadge" class="badge">WASM loading...</span>
      <span id="guardBanner" class="badge">Guard: -</span>
    </div>
    <div class="row">
      <button id="modeBtn" class="primary" onclick="toggleMode()">Chat &lt;-&gt; Terminal</button>
      <button onclick="subscribePush()">Enable Push</button>
    </div>
  </header>
  <div class="grid">
    <aside class="panel">
      <div class="row" style="justify-content:space-between;margin-bottom:8px;">
        <strong>Inbox</strong>
        <button onclick="refreshAll()">Sync</button>
      </div>
      <div id="inboxList"></div>
      <hr style="border-color:var(--border);margin:10px 0;" />
      <strong>Pending Approvals</strong>
      <div id="approvalsList"></div>
    </aside>
    <main class="panel">
      <div class="row" style="justify-content:space-between;margin-bottom:8px;">
        <span id="activeTitle">No thread selected</span>
        <div class="row">
          <select id="profileSelect"></select>
          <button onclick="hotSwap()">1-Tap Swap</button>
        </div>
      </div>
      <div id="handoffBanner" class="badge" style="display:none;margin-bottom:8px;"></div>
      <pre id="viewport">(connect WS or sync)</pre>
      <div class="vkbd">
        <button onclick="sendRaw('\x03')">Ctrl+C</button>
        <button onclick="sendRaw('\x1b')">Esc</button>
        <button onclick="sendRaw('\t')">Tab</button>
        <button onclick="loadDiff()">Load Diff</button>
      </div>
      <div id="diffPanel" style="margin-top:10px;">
        <pre id="diffView">(diff hidden)</pre>
        <div class="row">
          <input id="annFile" placeholder="file (src/lib.rs)" style="flex:1;" />
          <input id="annHunk" placeholder="hunk (@@ -1 +1,2 @@)" style="flex:1;" />
          <input id="annLine" placeholder="new_line" style="width:90px;" />
        </div>
        <div class="row" style="margin-top:6px;">
          <input id="annComment" placeholder="Diff line review comment..." style="flex:1;" />
          <button class="primary" onclick="postAnnotation()">Annotate</button>
        </div>
      </div>
    </main>
  </div>
<script>
let wasm = null, ws = null, uiState = null, selectedThread = null, viewMode = 'chat';
const token = new URLSearchParams(location.search).get('token') || localStorage.getItem('saif_bot_token') || '';
if (token) localStorage.setItem('saif_bot_token', token);
const authHdr = token ? { 'Authorization': 'Bearer ' + token } : {};

async function loadWasm() {
  const resp = await fetch('/assets/saif_bot_pwa.wasm');
  const bytes = await resp.arrayBuffer();
  const inst = await WebAssembly.instantiate(bytes, {});
  wasm = inst.instance.exports;
  wasm.saif_pwa_init();
  document.getElementById('wasmBadge').textContent = 'WASM ready (' + Math.round(bytes.byteLength/1024) + ' KB)';
}

function feedEvent(evObj) {
  if (!wasm) return;
  const enc = new TextEncoder().encode(JSON.stringify(evObj));
  const ptr = wasm.saif_pwa_alloc(enc.length);
  new Uint8Array(wasm.memory.buffer, ptr, enc.length).set(enc);
  const outLen = wasm.saif_pwa_apply_event(ptr, enc.length);
  wasm.saif_pwa_dealloc(ptr, enc.length);
  if (outLen > 0) {
    const outPtr = wasm.saif_pwa_output_ptr();
    const json = new TextDecoder().decode(new Uint8Array(wasm.memory.buffer, outPtr, outLen));
    uiState = JSON.parse(json);
    render();
  }
}

function render() {
  if (!uiState) return;
  if (!selectedThread && uiState.selected_thread_id) selectedThread = uiState.selected_thread_id;
  if (uiState.guard_banner) document.getElementById('guardBanner').textContent = uiState.guard_banner;
  if (uiState.handoff_banner) {
    const hb = document.getElementById('handoffBanner');
    hb.style.display = 'inline-block';
    hb.textContent = uiState.handoff_banner;
  }
  const list = document.getElementById('inboxList');
  list.innerHTML = '';
  for (const t of uiState.threads || []) {
    const el = document.createElement('div');
    el.className = 'item' + (t.thread_id === selectedThread ? ' active' : '');
    el.innerHTML = '<div><strong>' + t.title + '</strong></div><div class="row"><span class="badge ' + t.inbox_state + '">' + t.inbox_state + '</span><span>' + t.harness + '</span></div>';
    el.onclick = () => { selectedThread = t.thread_id; document.getElementById('activeTitle').textContent = t.title + ' [' + t.branch_name + ']'; render(); };
    list.appendChild(el);
  }
  const ap = document.getElementById('approvalsList');
  ap.innerHTML = '';
  for (const a of uiState.pending_approvals || []) {
    const d = document.createElement('div');
    d.className = 'item';
    d.innerHTML = '<div><strong>' + a.kind + '</strong>: ' + a.summary + '</div>';
    const b1 = document.createElement('button'); b1.className = 'ok'; b1.textContent = 'Approve';
    b1.onclick = () => resolveApproval(a.approval_id, 'approve');
    const b2 = document.createElement('button'); b2.className = 'danger'; b2.textContent = 'Deny';
    b2.onclick = () => resolveApproval(a.approval_id, 'deny');
    d.append(b1, b2);
    ap.appendChild(d);
  }
  const vp = document.getElementById('viewport');
  if (viewMode === 'terminal') {
    vp.textContent = (uiState.terminal_lines || []).join('\n') || '(empty PTY)';
  } else {
    vp.textContent = (uiState.transcript || []).map(x => '[' + x.kind + '] ' + x.text).join('\n') || '(no events yet)';
  }
}

function toggleMode() {
  viewMode = viewMode === 'chat' ? 'terminal' : 'chat';
  render();
}

function sendRaw(seq) {
  if (!ws || !selectedThread) return;
  ws.send(JSON.stringify({ type: 'pty.input', thread_id: selectedThread, bytes_b64: btoa(seq) }));
}

async function resolveApproval(id, decision) {
  await fetch('/api/approvals/' + encodeURIComponent(id) + '/resolve', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHdr },
    body: JSON.stringify({ decision })
  });
  await refreshAll();
}

async function hotSwap() {
  const pid = document.getElementById('profileSelect').value;
  if (!selectedThread || !pid) return;
  await fetch('/api/threads/' + encodeURIComponent(selectedThread) + '/swap', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHdr },
    body: JSON.stringify({ target_profile_id: pid })
  });
  await refreshAll();
}

async function loadDiff() {
  if (!selectedThread) return;
  const r = await fetch('/api/threads/' + encodeURIComponent(selectedThread) + '/diff', { headers: authHdr });
  const d = await r.json();
  document.getElementById('diffView').textContent = d.raw || '(clean worktree)';
}

async function postAnnotation() {
  if (!selectedThread) return;
  const nl = document.getElementById('annLine').value;
  await fetch('/api/threads/' + encodeURIComponent(selectedThread) + '/annotations', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHdr },
    body: JSON.stringify({
      file_path: document.getElementById('annFile').value,
      hunk_header: document.getElementById('annHunk').value || '@@ -1 +1 @@',
      new_line: nl ? Number(nl) : null,
      comment: document.getElementById('annComment').value
    })
  });
  document.getElementById('annComment').value = '';
}

async function refreshAll() {
  const [st, profs, apps] = await Promise.all([
    fetch('/api/status', { headers: authHdr }).then(r => r.json()),
    fetch('/api/profiles', { headers: authHdr }).then(r => r.json()),
    fetch('/api/approvals', { headers: authHdr }).then(r => r.json())
  ]);
  const sel = document.getElementById('profileSelect');
  sel.innerHTML = '';
  for (const p of profs) {
    const opt = document.createElement('option');
    opt.value = p.profile_id;
    opt.textContent = p.profile_id + ' (' + p.harness + ' / ' + p.state + ')';
    sel.appendChild(opt);
  }
  if (st.threads) feedEvent({ type: 'inbox.snapshot', threads: st.threads });
  for (const a of apps) {
    feedEvent({ type: 'approval.required', approval_id: a.approval_id, thread_id: a.thread_id, kind: a.kind, summary: a.summary, expires_at: a.expires_at });
  }
}

async function subscribePush() {
  if (!('serviceWorker' in navigator) || !('PushManager' in window)) return;
  const reg = await navigator.serviceWorker.register('/sw.js');
  const keyResp = await fetch('/api/push/vapid-key', { headers: authHdr }).then(r => r.json());
  if (!keyResp.public_key) return;
  const raw = atob(keyResp.public_key.replace(/-/g, '+').replace(/_/g, '/'));
  const appKey = Uint8Array.from(raw, c => c.charCodeAt(0));
  const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: appKey });
  const j = sub.toJSON();
  await fetch('/api/push/subscribe', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...authHdr },
    body: JSON.stringify({ endpoint: j.endpoint, p256dh: j.keys.p256dh, auth_secret: j.keys.auth, device_label: navigator.userAgent.slice(0, 48) })
  });
}

(async function boot() {
  await loadWasm();
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  ws = new WebSocket(proto + '//' + location.host + '/ws' + (token ? '?token=' + encodeURIComponent(token) : ''));
  ws.onmessage = (m) => { try { feedEvent(JSON.parse(m.data)); } catch (_) {} };
  await refreshAll();
})();
</script>
</body>
</html>
"###;
