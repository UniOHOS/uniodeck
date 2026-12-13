#!/usr/bin/env node
// UnioDeck Antigravity Sidecar launcher & loopback reverse proxy (zero third-party deps).
//
// Responsibilities:
// 1. Discover uniodeckd binary across explicit expanded search paths.
// 2. Serve built ui-web/dist static assets on ANTIGRAVITY_SIDECAR_WEB_PORT (127.0.0.1).
// 3. Inject sanitized human_token bootstrap into index.html (NEVER expose agent_token).
// 4. Reverse-proxy /api/v1/* (HTTP) and /ws/v1/* (WebSocket Upgrade) to live uniodeckd.
// 5. Render a clear, retryable Chinese guidance page whenever uniodeckd or ui-web/dist
//    is unavailable (never blank screen).
// 6. Provide built-in --selftest verifying /health, static serving, bootstrap isolation,
//    HTTP/WS proxying, path safety, and clean shutdown.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import { connect as netConnect } from 'node:net';
import { homedir } from 'node:os';
import { delimiter, dirname, extname, join, normalize, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const WEB_PORT_ENV_VAR = 'ANTIGRAVITY_SIDECAR_WEB_PORT';
const IS_WINDOWS = process.platform === 'win32';
const DAEMON_BIN_NAME = IS_WINDOWS ? 'uniodeckd.exe' : 'uniodeckd';
const SIDECAR_VERSION = '0.1.0';
const TOKEN_HEX_RE = /^[0-9a-fA-F]{64}$/;
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

const SIDE_DIR = dirname(fileURLToPath(import.meta.url));
const PLUGIN_ROOT = resolve(SIDE_DIR, '..', '..');

const SECURITY_HEADERS = Object.freeze({
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cross-Origin-Resource-Policy': 'same-origin',
});

const NO_STORE_HEADERS = Object.freeze({
  'Cache-Control': 'no-store, no-cache, must-revalidate',
  ...SECURITY_HEADERS,
});

const MIME_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
});

const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

export function isForbiddenTmpPath(rawPath) {
  if (!rawPath || typeof rawPath !== 'string') return false;
  const trimmed = rawPath.trim();
  if (!trimmed) return false;
  const normalized = normalize(trimmed).replace(/\/+$/, '');
  const resolved = resolve(trimmed).replace(/\/+$/, '');
  for (const candidate of [normalized, resolved]) {
    if (
      candidate === '/tmp' ||
      candidate.startsWith('/tmp/') ||
      candidate === '/dev/shm' ||
      candidate.startsWith('/dev/shm/')
    ) {
      return true;
    }
  }
  return false;
}

export function resolveRuntimePaths(env = process.env) {
  const stateOverride = (env.UNIODECK_STATE_DIR || '').trim();
  const tmpOverride = (env.UNIODECK_TMP_DIR || '').trim();
  const home = (env.HOME || '').trim() || homedir();

  const stateDir = stateOverride || join(home, '.local', 'state', 'uniodeck');
  const tmpDir = tmpOverride || join(stateDir, 'tmp');

  if (isForbiddenTmpPath(stateDir)) {
    return {
      ok: false,
      error: `UNIODECK_STATE_DIR 严禁指向 /tmp 或 /dev/shm: ${stateDir}`,
      stateDir,
      tmpDir,
      daemonJsonPath: join(stateDir, 'daemon.json'),
    };
  }
  if (isForbiddenTmpPath(tmpDir)) {
    return {
      ok: false,
      error: `UNIODECK_TMP_DIR 严禁指向 /tmp 或 /dev/shm: ${tmpDir}`,
      stateDir,
      tmpDir,
      daemonJsonPath: join(stateDir, 'daemon.json'),
    };
  }

  return {
    ok: true,
    error: null,
    stateDir,
    tmpDir,
    daemonJsonPath: join(stateDir, 'daemon.json'),
  };
}

export function discoverRepoRoot(env = process.env) {
  const envRoot = (env.UNIODECK_REPO_ROOT || '').trim();
  if (envRoot && existsSync(envRoot)) {
    try {
      if (statSync(envRoot).isDirectory()) return resolve(envRoot);
    } catch {
      // Fall through to relative discovery.
    }
  }
  const candidate = resolve(PLUGIN_ROOT, '..', '..');
  if (existsSync(join(candidate, 'Cargo.toml')) || existsSync(join(candidate, 'ui-web'))) {
    return candidate;
  }
  return null;
}

export function discoverDistDir(repoRoot, env = process.env) {
  const candidates = [];
  const envDist = (env.UNIODECK_UI_DIST_DIR || '').trim();
  if (envDist) candidates.push(resolve(envDist));
  candidates.push(join(PLUGIN_ROOT, 'ui-dist'));
  if (repoRoot) {
    candidates.push(join(repoRoot, 'ui-web', 'dist'));
  }

  for (const dir of candidates) {
    if (existsSync(join(dir, 'index.html'))) {
      return { found: dir, candidates };
    }
  }
  return { found: null, candidates };
}

function isExecutableFile(filePath) {
  try {
    const st = statSync(filePath);
    if (!st.isFile()) return false;
    if (!IS_WINDOWS) {
      accessSync(filePath, fsConstants.X_OK);
    }
    return true;
  } catch {
    return false;
  }
}

export function discoverDaemonBinary({ repoRoot, env = process.env } = {}) {
  const candidates = [];
  const seen = new Set();
  const push = (p) => {
    if (!p || typeof p !== 'string') return;
    const normalized = resolve(p);
    if (!seen.has(normalized)) {
      seen.add(normalized);
      candidates.push(normalized);
    }
  };

  const envBin = (env.UNIODECK_DAEMON_BIN || '').trim();
  if (envBin) push(envBin);

  const home = (env.HOME || '').trim() || homedir();
  if (repoRoot) {
    push(join(repoRoot, 'target', 'release', DAEMON_BIN_NAME));
    push(join(repoRoot, 'target', 'debug', DAEMON_BIN_NAME));
  }
  push(join(PLUGIN_ROOT, 'bin', DAEMON_BIN_NAME));
  push(join(home, '.local', 'bin', DAEMON_BIN_NAME));
  push(join(home, '.cargo', 'bin', DAEMON_BIN_NAME));

  const pathDirs = (env.PATH || '').split(delimiter).filter(Boolean);
  for (const dir of pathDirs) {
    push(join(dir, DAEMON_BIN_NAME));
  }
  if (!IS_WINDOWS) {
    push(join('/usr/local/bin', DAEMON_BIN_NAME));
    push(join('/usr/bin', DAEMON_BIN_NAME));
  }

  for (const cand of candidates) {
    if (isExecutableFile(cand)) {
      return { found: cand, searched: candidates };
    }
  }
  return { found: null, searched: candidates };
}

export function parseLoopbackBindAddr(bindAddr) {
  if (typeof bindAddr !== 'string' || !bindAddr.trim()) {
    throw new Error('bind_addr must be a non-empty loopback host:port');
  }
  const trimmed = bindAddr.trim();
  let host = '';
  let portStr = '';

  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']:');
    if (closeIdx === -1) {
      throw new Error(`invalid IPv6 bind_addr '${bindAddr}'`);
    }
    host = trimmed.slice(1, closeIdx);
    portStr = trimmed.slice(closeIdx + 2);
  } else {
    const lastColon = trimmed.lastIndexOf(':');
    if (lastColon === -1) {
      throw new Error(`bind_addr '${bindAddr}' missing port`);
    }
    host = trimmed.slice(0, lastColon);
    portStr = trimmed.slice(lastColon + 1);
  }

  const hostLower = host.toLowerCase();
  if (hostLower !== '127.0.0.1' && hostLower !== 'localhost' && hostLower !== '::1') {
    throw new Error(`bind_addr '${bindAddr}' must bind to loopback only`);
  }

  if (!/^\d+$/.test(portStr)) {
    throw new Error(`invalid port in bind_addr '${bindAddr}'`);
  }
  const port = Number.parseInt(portStr, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`bind_addr port out of range: ${portStr}`);
  }

  const connectHost = hostLower === '::1' ? '::1' : '127.0.0.1';
  const canonicalBindAddr = hostLower === '::1' ? `[::1]:${port}` : `127.0.0.1:${port}`;
  return { host: connectHost, port, canonicalBindAddr };
}

/**
 * Strictly validates daemon.json per protocol/spec/daemon-api-v1.md and strips agent_token
 * at the boundary so human UI and Sidecar logs can never observe agent credentials.
 */
export function parseDaemonJson(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new Error(`daemon.json JSON syntax error: ${err.message}`);
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('daemon.json root must be an object');
  }

  const pid = parsed.pid;
  if (!Number.isInteger(pid) || pid <= 0) {
    throw new Error('daemon.json pid must be a positive integer');
  }

  const { host, port, canonicalBindAddr } = parseLoopbackBindAddr(parsed.bind_addr);

  const humanToken = parsed.human_token;
  const agentToken = parsed.agent_token;
  if (typeof humanToken !== 'string' || !TOKEN_HEX_RE.test(humanToken)) {
    throw new Error('daemon.json human_token must be 64 ASCII hex chars');
  }
  if (typeof agentToken !== 'string' || !TOKEN_HEX_RE.test(agentToken)) {
    throw new Error('daemon.json agent_token must be 64 ASCII hex chars');
  }
  if (humanToken === agentToken) {
    throw new Error('daemon.json human_token and agent_token must be distinct');
  }

  const startedAtMs = parsed.started_at_ms;
  if (typeof startedAtMs !== 'number' || !Number.isFinite(startedAtMs) || startedAtMs <= 0) {
    throw new Error('daemon.json started_at_ms must be a positive number');
  }

  const version = typeof parsed.version === 'string' ? parsed.version.trim() : '';
  if (!version) {
    throw new Error('daemon.json version must be non-empty');
  }

  // Intentionally omit agent_token from returned structure.
  return Object.freeze({
    pid,
    host,
    port,
    bindAddr: canonicalBindAddr,
    humanToken,
    startedAtMs,
    version,
  });
}

export function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === 'EPERM';
  }
}

export function probeDaemonHealth(host, port, timeoutMs = 700) {
  return new Promise((resolveProbe) => {
    const req = httpRequest(
      {
        host,
        port,
        path: '/api/v1/health',
        method: 'GET',
        timeout: timeoutMs,
        headers: { Accept: 'application/json' },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          if (res.statusCode !== 200) {
            resolveProbe(false);
            return;
          }
          try {
            const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            resolveProbe(Boolean(body && body.ok === true && body.error == null && body.profile === 'offline-simulation-v2'));
          } catch {
            resolveProbe(false);
          }
        });
      },
    );
    req.on('timeout', () => {
      req.destroy();
      resolveProbe(false);
    });
    req.on('error', () => resolveProbe(false));
    req.end();
  });
}

function isLoopbackHostname(hostname) {
  const h = String(hostname || '').toLowerCase();
  return h === '127.0.0.1' || h === 'localhost' || h === '[::1]' || h === '::1';
}

function isValidLoopbackHostHeader(hostHeader) {
  if (!hostHeader || typeof hostHeader !== 'string') return true;
  try {
    const parsed = new URL(`http://${hostHeader}`);
    return isLoopbackHostname(parsed.hostname);
  } catch {
    return false;
  }
}

export function isAllowedSidecarOrigin(req, sidecarPort) {
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return false;
  }

  const origin = req.headers.origin;
  if (!origin || typeof origin !== 'string') return true;
  if (origin.startsWith('vscode-webview://')) return true;
  if (origin === 'null') {
    return secFetchSite === 'same-origin';
  }

  try {
    const parsed = new URL(origin);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (parsed.username || parsed.password) return false;
    if (!isLoopbackHostname(parsed.hostname)) return false;

    const effectivePort = parsed.port
      ? Number.parseInt(parsed.port, 10)
      : parsed.protocol === 'https:'
        ? 443
        : 80;
    if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65535) {
      return false;
    }
    if (!Number.isInteger(sidecarPort) || sidecarPort <= 0) {
      return false;
    }
    return effectivePort === sidecarPort;
  } catch {
    return false;
  }
}

export function isAllowedBootstrapRequest(req, sidecarPort) {
  if (!isAllowedSidecarOrigin(req, sidecarPort)) {
    return false;
  }
  const secFetchSite = String(req.headers['sec-fetch-site'] || '').trim().toLowerCase();
  if (secFetchSite && secFetchSite !== 'same-origin' && secFetchSite !== 'none') {
    return false;
  }
  const secFetchMode = String(req.headers['sec-fetch-mode'] || '').trim().toLowerCase();
  if (secFetchMode && secFetchMode !== 'navigate' && secFetchMode !== 'same-origin') {
    return false;
  }
  return true;
}

export function buildDaemonSpawnArgs(sidecarPort) {
  if (Number.isInteger(sidecarPort) && sidecarPort > 0 && sidecarPort <= 65535) {
    return ['--offline-workbench', '--sidecar-port', String(sidecarPort)];
  }
  return ['--offline-workbench'];
}

function hasControlChars(str) {
  return /[\r\n\0]/.test(str);
}

function serializeSafeScriptJson(obj) {
  return JSON.stringify(obj)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

export function injectBootstrapIntoHtml(indexHtml, daemon) {
  const bootstrap = {
    token: daemon.humanToken,
    callerSessionId: process.env.UNIODECK_CALLER_SESSION_ID,
    role: 'control',
    daemonVersion: daemon.version,
    daemonPid: daemon.pid,
  };
  const snippet = `<script>window.__UNIODECK_BOOTSTRAP__=${serializeSafeScriptJson(bootstrap)};</script>`;
  if (indexHtml.includes('</head>')) {
    return indexHtml.replace('</head>', `  ${snippet}\n  </head>`);
  }
  return `${snippet}\n${indexHtml}`;
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (ch) => {
    switch (ch) {
      case '&':
        return '&amp;';
      case '<':
        return '&lt;';
      case '>':
        return '&gt;';
      case '"':
        return '&quot;';
      case "'":
        return '&#39;';
      default:
        return ch;
    }
  });
}

function buildGuidanceHtml(diag) {
  let heading = 'UnioDeck 守护进程尚未就绪';
  let summary = '正在等待本机 uniodeckd 服务上线。';
  let badgeText = '等待守护进程';
  let badgeClass = 'warn';

  if (!diag.pathsOk) {
    heading = '运行目录路径不合规';
    summary = diag.pathsError || 'UNIODECK_STATE_DIR 与 UNIODECK_TMP_DIR 严禁位于 /tmp 或 /dev/shm。';
    badgeText = '配置错误';
    badgeClass = 'err';
  } else if (!diag.distAvailable) {
    heading = '未找到前端构建产物 ui-web/dist';
    summary = '请先构建共享前端产物，构建完成后点击下方重新检测即可加载工作台。';
    badgeText = '缺少前端产物';
    badgeClass = 'warn';
  } else if (!diag.daemonBinary) {
    heading = '未找到 uniodeckd 可执行文件';
    summary = '已在仓库构建目录、插件 bin、~/.local/bin、~/.cargo/bin 与 PATH 中探测，暂未发现 uniodeckd。';
    badgeText = '未安装守护进程';
    badgeClass = 'warn';
  } else if (!diag.daemonRunning) {
    heading = 'uniodeckd 尚未启动';
    summary = `已发现守护进程二进制文件（${diag.daemonBinary}），你可以点击下方按钮直接启动，或在终端手动启动后重连。`;
    badgeText = '守护进程离线';
    badgeClass = 'warn';
  }

  const canStartDaemon = Boolean(diag.pathsOk && diag.daemonBinary && !diag.daemonRunning);
  const searchedPreview = (diag.searchedDaemonPaths || []).slice(0, 8).join('\n');

  const buildHints = [];
  if (!diag.daemonBinary) {
    buildHints.push('# 编译并安装 uniodeckd');
    buildHints.push('cargo build --release -p uniodeck-daemon');
  } else if (!diag.daemonRunning) {
    buildHints.push('# 手动启动 uniodeckd（仅监听 127.0.0.1 回环）');
    buildHints.push(`"${diag.daemonBinary}"`);
  }
  if (!diag.distAvailable) {
    buildHints.push('# 构建三端共享 Web 前端');
    buildHints.push('pnpm --filter @uniodeck/ui build');
  }

  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="uniodeck-sidecar-mode" content="guidance" />
  <title>UnioDeck 侧栏引导</title>
  <style>
    :root {
      color-scheme: light dark;
      --bg: #0f141c;
      --card: #161d28;
      --border: #2a3547;
      --text: #e6edf3;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-hover: #0ea5e9;
      --warn: #f59e0b;
      --err: #f87171;
      --ok: #34d399;
      --code-bg: rgba(15, 23, 42, 0.72);
    }
    @media (prefers-color-scheme: light) {
      :root {
        --bg: #f8fafc;
        --card: #ffffff;
        --border: #cbd5e1;
        --text: #0f172a;
        --muted: #475569;
        --accent: #0284c7;
        --accent-hover: #0369a1;
        --code-bg: #f1f5f9;
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 20px;
      background: var(--bg);
      color: var(--text);
      font-family: system-ui, -apple-system, "Segoe UI", Roboto, "PingFang SC", "Noto Sans CJK SC", sans-serif;
      font-size: 14px;
      line-height: 1.55;
    }
    .panel {
      max-width: 720px;
      margin: 0 auto;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px 22px;
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 10px;
    }
    h1 { font-size: 18px; margin: 0; }
    .badge {
      font-size: 12px;
      font-weight: 600;
      padding: 3px 10px;
      border-radius: 999px;
      border: 1px solid currentColor;
      white-space: nowrap;
    }
    .badge.warn { color: var(--warn); }
    .badge.err { color: var(--err); }
    .badge.ok { color: var(--ok); }
    p.summary { margin: 0 0 16px; color: var(--muted); }
    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-bottom: 18px;
    }
    button {
      font: inherit;
      font-weight: 600;
      padding: 8px 16px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: transparent;
      color: var(--text);
      cursor: pointer;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #0b1120;
    }
    button.primary:hover:not(:disabled) { background: var(--accent-hover); }
    button:disabled { opacity: 0.6; cursor: default; }
    .status-msg {
      min-height: 20px;
      font-size: 13px;
      color: var(--muted);
      margin-bottom: 14px;
    }
    .grid {
      display: grid;
      grid-template-columns: 150px 1fr;
      gap: 6px 12px;
      font-size: 12.5px;
      padding: 12px;
      border-radius: 8px;
      background: var(--code-bg);
      border: 1px solid var(--border);
      margin-bottom: 14px;
      word-break: break-all;
    }
    .grid .k { color: var(--muted); }
    pre {
      margin: 8px 0 0;
      padding: 10px 12px;
      border-radius: 8px;
      background: var(--code-bg);
      border: 1px solid var(--border);
      overflow-x: auto;
      font-size: 12px;
      line-height: 1.5;
    }
    details { margin-top: 12px; font-size: 12.5px; color: var(--muted); }
    summary { cursor: pointer; }
  </style>
</head>
<body>
  <main class="panel">
    <div class="header">
      <h1>${escapeHtml(heading)}</h1>
      <span class="badge ${badgeClass}">${escapeHtml(badgeText)}</span>
    </div>
    <p class="summary">${escapeHtml(summary)}</p>

    <div class="actions">
      ${canStartDaemon ? '<button id="btn-start" class="primary" type="button">启动 uniodeckd 并连接</button>' : ''}
      <button id="btn-retry" class="${canStartDaemon ? '' : 'primary'}" type="button">重新检测</button>
    </div>
    <div id="status-msg" class="status-msg" role="status" aria-live="polite"></div>

    <div class="grid">
      <div class="k">状态目录</div><div>${escapeHtml(diag.stateDir || '<unset>')}</div>
      <div class="k">daemon.json</div><div>${escapeHtml(diag.daemonReason || 'missing')}</div>
      <div class="k">uniodeckd 路径</div><div>${escapeHtml(diag.daemonBinary || '未找到')}</div>
      <div class="k">前端产物</div><div>${escapeHtml(diag.distDir || '未找到 ui-web/dist')}</div>
      <div class="k">侧栏端口</div><div>127.0.0.1:${escapeHtml(String(diag.sidecarPort || 0))}</div>
    </div>

    ${buildHints.length > 0 ? `<div><strong>快速命令</strong><pre>${escapeHtml(buildHints.join('\n'))}</pre></div>` : ''}

    ${searchedPreview ? `<details><summary>查看已探测的 uniodeckd 候选路径</summary><pre>${escapeHtml(searchedPreview)}</pre></details>` : ''}
  </main>
  <script>
    const msgEl = document.getElementById('status-msg');
    const retryBtn = document.getElementById('btn-retry');
    const startBtn = document.getElementById('btn-start');

    async function checkReady() {
      try {
        const res = await fetch('/__sidecar/status', { cache: 'no-store' });
        if (!res.ok) return false;
        const data = await res.json();
        if (data.daemon_running && data.dist_available) {
          msgEl.textContent = '已检测到 uniodeckd 上线，正在载入工作台...';
          location.reload();
          return true;
        }
        msgEl.textContent = '尚未就绪：' + (data.daemon_reason || '等待 uniodeckd 启动');
      } catch (err) {
        msgEl.textContent = '检测请求失败，请稍后重试。';
      }
      return false;
    }

    retryBtn?.addEventListener('click', async () => {
      retryBtn.disabled = true;
      msgEl.textContent = '正在重新检测 uniodeckd 与前端资源...';
      try {
        await checkReady();
      } finally {
        retryBtn.disabled = false;
      }
    });

    startBtn?.addEventListener('click', async () => {
      startBtn.disabled = true;
      if (retryBtn) retryBtn.disabled = true;
      msgEl.textContent = '正在拉起 uniodeckd 守护进程...';
      try {
        const res = await fetch('/__sidecar/start-daemon', { method: 'POST' });
        const data = await res.json().catch(() => ({}));
        if (res.ok && data.ok) {
          msgEl.textContent = 'uniodeckd 启动成功，正在载入工作台...';
          location.reload();
          return;
        }
        msgEl.textContent = '启动失败：' + (data.message || ('HTTP ' + res.status));
      } catch (err) {
        msgEl.textContent = '启动请求异常：' + String(err);
      } finally {
        startBtn.disabled = false;
        if (retryBtn) retryBtn.disabled = false;
      }
    });

    setInterval(() => {
      void checkReady();
    }, 3000);
  </script>
</body>
</html>
`;
}

export class UnioDeckSidecarServer {
  #port;
  #env;
  #repoRoot;
  #server = null;
  #activePort = 0;
  #upgradeSockets = new Set();
  #spawnedDaemon = null;

  constructor({ port, env = process.env } = {}) {
    const rawPort = port !== undefined ? port : Number.parseInt(env[WEB_PORT_ENV_VAR] || '0', 10);
    if (!Number.isInteger(rawPort) || rawPort < 0 || rawPort > 65535) {
      throw new Error(`Invalid ${WEB_PORT_ENV_VAR}: ${String(env[WEB_PORT_ENV_VAR])}`);
    }
    this.#port = rawPort;
    this.#env = env;
    this.#repoRoot = discoverRepoRoot(env);
  }

  get port() {
    return this.#activePort;
  }

  async #inspectStatus({ checkHttp = true } = {}) {
    const paths = resolveRuntimePaths(this.#env);
    const dist = discoverDistDir(this.#repoRoot, this.#env);
    const bin = discoverDaemonBinary({ repoRoot: this.#repoRoot, env: this.#env });

    if (!paths.ok) {
      return {
        pathsOk: false,
        pathsError: paths.error,
        stateDir: paths.stateDir,
        tmpDir: paths.tmpDir,
        daemonJsonPath: paths.daemonJsonPath,
        distAvailable: Boolean(dist.found),
        distDir: dist.found,
        daemonBinary: bin.found,
        searchedDaemonPaths: bin.searched,
        daemonRunning: false,
        daemonReason: 'invalid_runtime_paths',
        daemon: null,
        sidecarPort: this.#activePort,
      };
    }

    let daemonRunning = false;
    let daemonReason = 'missing_daemon_json';
    let daemon = null;

    if (existsSync(paths.daemonJsonPath)) {
      try {
        const raw = readFileSync(paths.daemonJsonPath, 'utf8');
        const parsed = parseDaemonJson(raw);
        if (!isPidAlive(parsed.pid)) {
          daemonReason = `stale_pid (${parsed.pid})`;
        } else if (checkHttp) {
          const healthy = await probeDaemonHealth(parsed.host, parsed.port);
          if (healthy) {
            daemonRunning = true;
            daemonReason = 'running';
            daemon = parsed;
          } else {
            daemonReason = `health_unverified_or_incompatible (${parsed.bindAddr})`;
          }
        } else {
          daemonRunning = true;
          daemonReason = 'running';
          daemon = parsed;
        }
      } catch (err) {
        daemonReason = `invalid_daemon_json: ${err.message}`;
      }
    }

    return {
      pathsOk: true,
      pathsError: null,
      stateDir: paths.stateDir,
      tmpDir: paths.tmpDir,
      daemonJsonPath: paths.daemonJsonPath,
      distAvailable: Boolean(dist.found),
      distDir: dist.found,
      daemonBinary: bin.found,
      searchedDaemonPaths: bin.searched,
      daemonRunning,
      daemonReason,
      daemon,
      sidecarPort: this.#activePort,
    };
  }

  #publicHealthPayload(diag) {
    // Strictly never include human_token or agent_token in health/status JSON.
    return {
      ok: true,
      service: 'uniodeck-sidecar',
      version: SIDECAR_VERSION,
      port: this.#activePort,
      dist_available: diag.distAvailable,
      dist_dir: diag.distDir,
      daemon_running: diag.daemonRunning,
      daemon_reason: diag.daemonReason,
      daemon_version: diag.daemon ? diag.daemon.version : null,
      daemon_pid: diag.daemon ? diag.daemon.pid : null,
      daemon_bind_addr: diag.daemon ? diag.daemon.bindAddr : null,
      daemon_binary: diag.daemonBinary,
      state_dir: diag.stateDir,
    };
  }

  #sendJson(res, status, obj, extraHeaders = {}) {
    if (res.headersSent || res.writableEnded) return;
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      ...NO_STORE_HEADERS,
      ...extraHeaders,
    });
    res.end(JSON.stringify(obj));
  }

  async #tryStartDaemon() {
    const diag = await this.#inspectStatus({ checkHttp: true });
    if (!diag.pathsOk) {
      return { ok: false, status: 400, message: diag.pathsError };
    }
    if (diag.daemonRunning) {
      return { ok: true, status: 200, message: 'uniodeckd already running' };
    }
    if (diag.daemonReason.startsWith('health_unverified_or_incompatible')) {
      return { ok: false, status: 409, message: diag.daemonReason };
    }
    if (!diag.daemonBinary) {
      return { ok: false, status: 404, message: '未找到 uniodeckd 可执行文件' };
    }

    try {
      mkdirSync(diag.stateDir, { recursive: true, mode: 0o700 });
      mkdirSync(diag.tmpDir, { recursive: true, mode: 0o700 });
    } catch (err) {
      return { ok: false, status: 500, message: `无法创建状态目录: ${err.message}` };
    }

    try {
      const daemonArgs = buildDaemonSpawnArgs(this.#activePort);
      const spawnEnv = {
        ...this.#env,
        UNIODECK_STATE_DIR: diag.stateDir,
        UNIODECK_TMP_DIR: diag.tmpDir,
        [WEB_PORT_ENV_VAR]: String(this.#activePort),
      };
      // Preserve explicit restrictions. No registry probing or agent provisioning.
      const child = spawn(diag.daemonBinary, daemonArgs, {
        detached: true,
        stdio: 'ignore',
        windowsHide: true,
        env: spawnEnv,
      });
      child.unref();
      this.#spawnedDaemon = child;
    } catch (err) {
      return { ok: false, status: 500, message: `拉起 uniodeckd 失败: ${err.message}` };
    }

    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      const probe = await this.#inspectStatus({ checkHttp: true });
      if (probe.daemonRunning) {
        return { ok: true, status: 200, message: 'uniodeckd started' };
      }
      await new Promise((r) => setTimeout(r, 150));
    }

    return { ok: false, status: 504, message: '等待 uniodeckd 写入有效 daemon.json 超时（5s）' };
  }

  #proxyHttpToDaemon(req, res, daemon) {
    const upstreamHeaders = {};
    for (const [key, val] of Object.entries(req.headers)) {
      const lower = key.toLowerCase();
      if (HOP_BY_HOP_HEADERS.has(lower)) continue;
      if (lower === 'host') continue;
      if (lower === 'origin') {
        if (typeof val === 'string' && !hasControlChars(val)) {
          upstreamHeaders.origin = val;
        }
        continue;
      }
      if (val !== undefined) {
        upstreamHeaders[key] = val;
      }
    }
    upstreamHeaders.host = daemon.bindAddr;

    const proxyReq = httpRequest(
      {
        host: daemon.host,
        port: daemon.port,
        method: req.method,
        path: req.url,
        headers: upstreamHeaders,
        timeout: 120000,
      },
      (proxyRes) => {
        const respHeaders = { ...SECURITY_HEADERS };
        for (const [key, val] of Object.entries(proxyRes.headers)) {
          const lower = key.toLowerCase();
          if (HOP_BY_HOP_HEADERS.has(lower)) continue;
          if (val !== undefined) respHeaders[key] = val;
        }
        res.writeHead(proxyRes.statusCode || 502, respHeaders);
        proxyRes.pipe(res);
      },
    );

    proxyReq.on('timeout', () => {
      proxyReq.destroy(new Error('Upstream uniodeckd request timeout'));
    });

    proxyReq.on('error', (err) => {
      this.#sendJson(res, 502, {
        code: 'ERR_UPSTREAM_PROXY',
        message: `反向代理到 uniodeckd 失败: ${err.message}`,
        retryable: true,
      });
    });

    req.on('aborted', () => {
      proxyReq.destroy();
    });

    req.pipe(proxyReq);
  }

  async #handleUpgrade(req, socket, head) {
    const rawUrl = req.url || '/';
    if (hasControlChars(rawUrl)) {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    let url;
    try {
      url = new URL(rawUrl, 'http://127.0.0.1');
    } catch {
      socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    if (!url.pathname.startsWith('/ws/v1/')) {
      socket.end('HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    if (!isValidLoopbackHostHeader(req.headers.host) || !isAllowedSidecarOrigin(req, this.#activePort)) {
      socket.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const diag = await this.#inspectStatus({ checkHttp: true });
    if (!diag.daemonRunning || !diag.daemon) {
      socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }

    const daemon = diag.daemon;
    const upstream = netConnect({ host: daemon.host, port: daemon.port });
    this.#upgradeSockets.add(socket);
    this.#upgradeSockets.add(upstream);

    const cleanup = () => {
      this.#upgradeSockets.delete(socket);
      this.#upgradeSockets.delete(upstream);
      if (!socket.destroyed) socket.destroy();
      if (!upstream.destroyed) upstream.destroy();
    };

    upstream.on('error', () => {
      if (!socket.destroyed && socket.writable) {
        socket.end('HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n');
      }
      cleanup();
    });
    socket.on('error', cleanup);
    upstream.on('close', cleanup);
    socket.on('close', cleanup);

    upstream.on('connect', () => {
      socket.setNoDelay(true);
      upstream.setNoDelay(true);

      const lines = [`GET ${url.pathname}${url.search} HTTP/1.1`];
      lines.push(`Host: ${daemon.bindAddr}`);
      if (typeof req.headers.origin === 'string' && !hasControlChars(req.headers.origin)) {
        lines.push(`Origin: ${req.headers.origin}`);
      }

      const forwardKeys = [
        'upgrade',
        'connection',
        'sec-websocket-key',
        'sec-websocket-version',
        'sec-websocket-protocol',
        'sec-websocket-extensions',
      ];
      for (const key of forwardKeys) {
        const val = req.headers[key];
        if (typeof val === 'string' && !hasControlChars(val)) {
          lines.push(`${key}: ${val}`);
        }
      }

      upstream.write(`${lines.join('\r\n')}\r\n\r\n`);
      if (head && head.length > 0) {
        upstream.write(head);
      }

      upstream.pipe(socket);
      socket.pipe(upstream);
    });
  }

  #serveStaticFile(req, res, distDir, pathname) {
    if (pathname.includes('..') || pathname.toLowerCase().includes('%2e%2e')) {
      this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_PATH', message: 'Path traversal rejected' });
      return;
    }

    let decodedPath;
    try {
      decodedPath = decodeURIComponent(pathname);
    } catch {
      this.#sendJson(res, 400, { code: 'ERR_BAD_PATH', message: 'Malformed URI encoding' });
      return;
    }

    if (decodedPath.includes('\0') || decodedPath.includes('\\') || decodedPath.includes('..')) {
      this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_PATH', message: 'Forbidden path character' });
      return;
    }

    const relPath = decodedPath.replace(/^\/+/, '');
    const distRoot = resolve(distDir);
    const fullPath = resolve(distRoot, relPath);
    const relFromRoot = relative(distRoot, fullPath);

    if (!relFromRoot || relFromRoot.startsWith('..') || relFromRoot.includes('..')) {
      this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_PATH', message: 'Path escapes static root' });
      return;
    }

    if (!existsSync(fullPath)) {
      this.#sendJson(res, 404, { code: 'ERR_NOT_FOUND', message: 'Static asset not found' });
      return;
    }

    try {
      const st = statSync(fullPath);
      if (!st.isFile()) {
        this.#sendJson(res, 404, { code: 'ERR_NOT_FOUND', message: 'Static asset is not a file' });
        return;
      }
      const ext = extname(fullPath).toLowerCase();
      const contentType = MIME_TYPES[ext] || 'application/octet-stream';
      const content = readFileSync(fullPath);
      res.writeHead(200, {
        'Content-Type': contentType,
        'Content-Length': String(content.byteLength),
        'Cache-Control': 'no-cache',
        ...SECURITY_HEADERS,
      });
      res.end(req.method === 'HEAD' ? undefined : content);
    } catch (err) {
      this.#sendJson(res, 500, { code: 'ERR_STATIC_READ', message: err.message });
    }
  }

  async #handleRequest(req, res) {
    if (!isValidLoopbackHostHeader(req.headers.host)) {
      this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_HOST', message: 'Loopback host required' });
      return;
    }

    const rawUrl = req.url || '/';
    if (hasControlChars(rawUrl)) {
      this.#sendJson(res, 400, { code: 'ERR_BAD_REQUEST', message: 'Invalid request URL' });
      return;
    }

    let url;
    try {
      const normalizedRaw = rawUrl.startsWith('//') ? `/${rawUrl.replace(/^\/+/, '')}` : rawUrl;
      url = new URL(normalizedRaw, 'http://127.0.0.1');
    } catch {
      this.#sendJson(res, 400, { code: 'ERR_BAD_REQUEST', message: 'Malformed request URL' });
      return;
    }

    const isRead = req.method === 'GET' || req.method === 'HEAD';

    if (isRead && (url.pathname === '/health' || url.pathname === '/__sidecar/status')) {
      const diag = await this.#inspectStatus({ checkHttp: true });
      const body = JSON.stringify(this.#publicHealthPayload(diag));
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(body)),
        ...NO_STORE_HEADERS,
      });
      res.end(req.method === 'HEAD' ? undefined : body);
      return;
    }

    if (req.method === 'POST' && url.pathname === '/__sidecar/start-daemon') {
      if (!isAllowedSidecarOrigin(req, this.#activePort)) {
        this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_ORIGIN', message: 'Origin rejected' });
        return;
      }
      const result = await this.#tryStartDaemon();
      this.#sendJson(res, result.status, { ok: result.ok, message: result.message });
      return;
    }

    if (url.pathname.startsWith('/api/v1/')) {
      if (!isAllowedSidecarOrigin(req, this.#activePort)) {
        this.#sendJson(res, 403, { code: 'ERR_FORBIDDEN_ORIGIN', message: 'Origin rejected' });
        return;
      }
      const diag = await this.#inspectStatus({ checkHttp: true });
      if (!diag.daemonRunning || !diag.daemon) {
        this.#sendJson(res, 503, {
          code: 'ERR_DAEMON_OFFLINE',
          message: 'uniodeckd 尚未运行或 daemon.json 不可用',
          retryable: true,
        });
        return;
      }
      this.#proxyHttpToDaemon(req, res, diag.daemon);
      return;
    }

    if (isRead && (url.pathname === '/' || url.pathname === '/index.html')) {
      if (!isAllowedBootstrapRequest(req, this.#activePort)) {
        this.#sendJson(res, 403, {
          code: 'ERR_FORBIDDEN_BOOTSTRAP_ORIGIN',
          message: 'Cross-origin or non-navigation bootstrap access rejected',
        });
        return;
      }
      const diag = await this.#inspectStatus({ checkHttp: true });
      let html;
      if (diag.pathsOk && diag.distAvailable && diag.daemonRunning && diag.daemon) {
        const indexRaw = readFileSync(join(diag.distDir, 'index.html'), 'utf8');
        html = injectBootstrapIntoHtml(indexRaw, diag.daemon);
      } else {
        html = buildGuidanceHtml(diag);
      }
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Length': String(Buffer.byteLength(html)),
        ...NO_STORE_HEADERS,
      });
      res.end(req.method === 'HEAD' ? undefined : html);
      return;
    }

    if (isRead) {
      const dist = discoverDistDir(this.#repoRoot, this.#env);
      if (dist.found) {
        this.#serveStaticFile(req, res, dist.found, url.pathname);
        return;
      }
    }

    this.#sendJson(res, 404, { code: 'ERR_NOT_FOUND', message: 'Route not found' });
  }

  start() {
    if (this.#server) {
      return Promise.resolve({ port: this.#activePort });
    }
    const server = createServer((req, res) => {
      void this.#handleRequest(req, res).catch((err) => {
        this.#sendJson(res, 500, {
          code: 'ERR_INTERNAL',
          message: err?.message || 'Internal sidecar error',
        });
      });
    });

    server.on('upgrade', (req, socket, head) => {
      void this.#handleUpgrade(req, socket, head).catch(() => {
        if (!socket.destroyed) socket.destroy();
      });
    });

    server.requestTimeout = 30000;
    server.headersTimeout = 15000;
    this.#server = server;

    return new Promise((resolveListen, rejectListen) => {
      server.once('error', (err) => rejectListen(err));
      server.listen(this.#port, '127.0.0.1', () => {
        const addr = server.address();
        this.#activePort = addr && typeof addr === 'object' ? addr.port : this.#port;
        resolveListen({ port: this.#activePort });
      });
    });
  }

  close() {
    for (const sock of this.#upgradeSockets) {
      if (!sock.destroyed) sock.destroy();
    }
    this.#upgradeSockets.clear();
    return new Promise((resolveClose) => {
      if (!this.#server) {
        resolveClose();
        return;
      }
      const srv = this.#server;
      this.#server = null;
      srv.closeAllConnections?.();
      srv.close(() => resolveClose());
    });
  }
}

function httpGetText(port, path, headers = {}) {
  return new Promise((resolveGet, rejectGet) => {
    const req = httpRequest(
      { host: '127.0.0.1', port, path, method: 'GET', headers, timeout: 5000 },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolveGet({
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          });
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error(`GET ${path} timeout`));
    });
    req.on('error', rejectGet);
    req.end();
  });
}

function testWebSocketUpgrade(port, path, origin) {
  return new Promise((resolveWs, rejectWs) => {
    const key = Buffer.from('uniodeck-selftest').toString('base64');
    const sock = netConnect({ host: '127.0.0.1', port });
    let buffer = '';
    let settled = false;
    const finish = (err, val) => {
      if (settled) return;
      settled = true;
      sock.destroy();
      if (err) rejectWs(err);
      else resolveWs(val);
    };

    const timer = setTimeout(() => finish(new Error('WS upgrade timeout')), 3000);
    sock.on('error', (err) => {
      clearTimeout(timer);
      finish(err);
    });
    sock.on('connect', () => {
      const lines = [
        `GET ${path} HTTP/1.1`,
        `Host: 127.0.0.1:${port}`,
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Key: ${key}`,
        'Sec-WebSocket-Version: 13',
      ];
      if (origin) lines.push(`Origin: ${origin}`);
      sock.write(`${lines.join('\r\n')}\r\n\r\n`);
    });
    sock.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      const headerEnd = buffer.indexOf('\r\n\r\n');
      if (headerEnd === -1) return;
      const headText = buffer.slice(0, headerEnd);
      const statusLine = headText.split('\r\n')[0] || '';
      const rest = buffer.slice(headerEnd + 4);
      if (statusLine.includes(' 101 ')) {
        if (rest.includes('WS_ECHO_OK')) {
          clearTimeout(timer);
          finish(null, { statusLine, echoed: true });
        } else {
          sock.write('PING_FROM_CLIENT');
        }
      } else {
        clearTimeout(timer);
        finish(null, { statusLine, echoed: false });
      }
    });
  });
}

function createMockDaemonServer(observed) {
  const server = createServer((req, res) => {
    if (observed) {
      observed.httpOrigins.push(req.headers.origin ?? null);
    }
    if (req.url === '/api/v1/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({ ok: true, profile: 'offline-simulation-v2', version: '0.1.0-selftest' }));
      return;
    }
    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ code: 'ERR_NOT_FOUND', message: 'not found', retryable: false }));
  });

  server.on('upgrade', (req, socket) => {
    if (observed) {
      observed.wsOrigins.push(req.headers.origin ?? null);
    }
    const key = req.headers['sec-websocket-key'];
    const accept = createHash('sha1').update(`${key || ''}${WS_GUID}`).digest('base64');
    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '',
        '',
      ].join('\r\n'),
    );
    socket.on('data', () => {
      socket.write('WS_ECHO_OK');
    });
    socket.on('error', () => {
      if (!socket.destroyed) socket.destroy();
    });
  });

  return server;
}

function assertCheck(cond, msg) {
  if (!cond) throw new Error(`SELFTEST_ASSERT_FAILED: ${msg}`);
}

function chooseSelftestScratchBase(repoRoot) {
  const envTmp = (process.env.UNIODECK_TMP_DIR || '').trim();
  if (envTmp && !isForbiddenTmpPath(envTmp)) {
    mkdirSync(envTmp, { recursive: true });
    return envTmp;
  }
  if (repoRoot) {
    const buildTmp = join(repoRoot, '.build_tmp');
    mkdirSync(buildTmp, { recursive: true });
    return buildTmp;
  }
  const fallback = join(homedir(), '.cache', 'uniodeck-sidecar-selftest');
  mkdirSync(fallback, { recursive: true });
  return fallback;
}

async function runSelftest() {
  const repoRoot = discoverRepoRoot(process.env);
  const scratchBase = chooseSelftestScratchBase(repoRoot);
  const tempRoot = mkdtempSync(join(scratchBase, 'sidecar-selftest-'));
  const stateDir = join(tempRoot, 'state');
  const tmpDir = join(tempRoot, 'tmp');
  mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  mkdirSync(tmpDir, { recursive: true, mode: 0o700 });

  let sidecar = null;
  let mockDaemon = null;

  try {
    // 1. Validate runtime path guard rejects /tmp and /dev/shm.
    assertCheck(!resolveRuntimePaths({ ...process.env, UNIODECK_STATE_DIR: '/tmp/uniodeck' }).ok, 'must reject /tmp');
    assertCheck(
      !resolveRuntimePaths({ ...process.env, UNIODECK_STATE_DIR: stateDir, UNIODECK_TMP_DIR: '/dev/shm/u' }).ok,
      'must reject /dev/shm',
    );

    // 2. Validate daemon.json contract negative cases.
    const sampleHuman = 'a'.repeat(64);
    const sampleAgent = 'b'.repeat(64);
    let nonLoopbackRejected = false;
    try {
      parseDaemonJson(
        JSON.stringify({
          pid: process.pid,
          bind_addr: '0.0.0.0:47291',
          human_token: sampleHuman,
          agent_token: sampleAgent,
          started_at_ms: Date.now(),
          version: '0.1.0',
        }),
      );
    } catch {
      nonLoopbackRejected = true;
    }
    assertCheck(nonLoopbackRejected, 'non-loopback bind_addr must be rejected');

    let sameTokenRejected = false;
    try {
      parseDaemonJson(
        JSON.stringify({
          pid: process.pid,
          bind_addr: '127.0.0.1:47291',
          human_token: sampleHuman,
          agent_token: sampleHuman,
          started_at_ms: Date.now(),
          version: '0.1.0',
        }),
      );
    } catch {
      sameTokenRejected = true;
    }
    assertCheck(sameTokenRejected, 'identical human_token and agent_token must be rejected');

    // 3. Start sidecar on ephemeral port with empty stateDir -> guidance page mode.
    const testEnv = {
      ...process.env,
      UNIODECK_STATE_DIR: stateDir,
      UNIODECK_TMP_DIR: tmpDir,
      [WEB_PORT_ENV_VAR]: '0',
    };
    sidecar = new UnioDeckSidecarServer({ port: 0, env: testEnv });
    const { port } = await sidecar.start();

    const healthOff = await httpGetText(port, '/health');
    assertCheck(healthOff.status === 200, `/health expected 200, got ${healthOff.status}`);
    const healthOffJson = JSON.parse(healthOff.body);
    assertCheck(healthOffJson.ok === true, '/health ok must be true');
    assertCheck(healthOffJson.daemon_running === false, '/health daemon_running must be false before daemon');

    const guideRes = await httpGetText(port, '/');
    assertCheck(guideRes.status === 200, `guidance GET / expected 200, got ${guideRes.status}`);
    assertCheck(guideRes.body.includes('UnioDeck'), 'guidance page must contain UnioDeck');
    assertCheck(guideRes.body.includes('重新检测'), 'guidance page must provide retry action');

    // 4. Start in-process mock uniodeckd and write valid daemon.json.
    const observedUpstream = { httpOrigins: [], wsOrigins: [] };
    mockDaemon = createMockDaemonServer(observedUpstream);
    const daemonPort = await new Promise((resolvePort, rejectPort) => {
      mockDaemon.once('error', rejectPort);
      mockDaemon.listen(0, '127.0.0.1', () => {
        const addr = mockDaemon.address();
        resolvePort(addr.port);
      });
    });

    const daemonJsonPath = join(stateDir, 'daemon.json');
    writeFileSync(
      daemonJsonPath,
      JSON.stringify({
        pid: process.pid,
        bind_addr: `127.0.0.1:${daemonPort}`,
        human_token: sampleHuman,
        agent_token: sampleAgent,
        started_at_ms: Date.now(),
        version: '0.1.0-selftest',
      }),
      { mode: 0o600 },
    );

    const healthOn = await httpGetText(port, '/health');
    assertCheck(healthOn.status === 200, 'live /health expected 200');
    assertCheck(!healthOn.body.includes(sampleHuman), '/health must not leak human_token');
    assertCheck(!healthOn.body.includes(sampleAgent), '/health must not leak agent_token');
    const healthOnJson = JSON.parse(healthOn.body);
    assertCheck(healthOnJson.daemon_running === true, 'live /health daemon_running must be true');

    // Verify daemon spawn args register --sidecar-port <port>.
    assertCheck(
      JSON.stringify(buildDaemonSpawnArgs(port)) === JSON.stringify(['--offline-workbench', '--sidecar-port', String(port)]),
      'daemon spawn args must pass --sidecar-port <port>',
    );

    // Verify Origin allowlist rejects portless http(s)://localhost and file:// origins.
    assertCheck(
      !isAllowedSidecarOrigin({ headers: { origin: 'http://localhost' } }, port),
      'portless http://localhost Origin must be rejected',
    );
    assertCheck(
      !isAllowedSidecarOrigin({ headers: { origin: 'http://127.0.0.1' } }, port),
      'portless http://127.0.0.1 Origin must be rejected',
    );
    assertCheck(
      !isAllowedSidecarOrigin({ headers: { origin: 'https://localhost' } }, port),
      'portless https://localhost Origin must be rejected',
    );
    assertCheck(
      !isAllowedSidecarOrigin({ headers: { origin: 'file://' } }, port),
      'file:// Origin must be rejected',
    );
    assertCheck(
      !isAllowedSidecarOrigin({ headers: { origin: 'file:///tmp/evil.html' } }, port),
      'file:/// path Origin must be rejected',
    );
    assertCheck(
      isAllowedSidecarOrigin({ headers: { origin: `http://127.0.0.1:${port}` } }, port),
      'exact sidecar port Origin must be allowed',
    );

    // Verify cross-site and cross-port reads of bootstrap GET / are rejected (no human_token leak).
    const crossSiteRoot = await httpGetText(port, '/', { 'Sec-Fetch-Site': 'cross-site' });
    assertCheck(crossSiteRoot.status === 403, `cross-site GET / expected 403, got ${crossSiteRoot.status}`);
    assertCheck(!crossSiteRoot.body.includes(sampleHuman), 'cross-site GET / must never leak human_token');

    const sameSiteRoot = await httpGetText(port, '/', { 'Sec-Fetch-Site': 'same-site' });
    assertCheck(sameSiteRoot.status === 403, `same-site GET / expected 403, got ${sameSiteRoot.status}`);
    assertCheck(!sameSiteRoot.body.includes(sampleHuman), 'same-site GET / must never leak human_token');

    const portlessOriginRoot = await httpGetText(port, '/', { Origin: 'http://localhost' });
    assertCheck(portlessOriginRoot.status === 403, `portless Origin GET / expected 403, got ${portlessOriginRoot.status}`);

    const fileOriginRoot = await httpGetText(port, '/', { Origin: 'file://' });
    assertCheck(fileOriginRoot.status === 403, `file:// Origin GET / expected 403, got ${fileOriginRoot.status}`);

    const indexRes = await httpGetText(port, '/', {
      'Sec-Fetch-Site': 'same-origin',
      'Sec-Fetch-Mode': 'navigate',
    });
    assertCheck(indexRes.status === 200, `live GET / expected 200, got ${indexRes.status}`);
    if (healthOnJson.dist_available) {
      assertCheck(indexRes.body.includes('__UNIODECK_BOOTSTRAP__'), 'index.html must inject bootstrap');
      assertCheck(indexRes.body.includes(sampleHuman), 'bootstrap must carry human_token');
      assertCheck(!indexRes.body.includes(sampleAgent), 'index.html must NEVER expose agent_token');

      const assetMatches = [...indexRes.body.matchAll(/(?:src|href)="\.\/(assets\/[^"]+)"/g)];
      assertCheck(assetMatches.length > 0, 'ui-web/dist/index.html must reference built assets');
      for (const m of assetMatches) {
        const assetRes = await httpGetText(port, `/${m[1]}`);
        assertCheck(assetRes.status === 200, `static asset /${m[1]} expected 200, got ${assetRes.status}`);
        assertCheck(assetRes.body.length > 0, `static asset /${m[1]} must be non-empty`);
      }
    }

    // 5. Verify path traversal rejection.
    const travRes = await httpGetText(port, '/..%2f..%2fetc/passwd');
    assertCheck(travRes.status === 400 || travRes.status === 403 || travRes.status === 404, 'path traversal must fail');

    // 6. Verify HTTP /api/v1/* reverse proxy preserves validated local Origin (never forges daemon Origin).
    const sidecarOrigin = `http://127.0.0.1:${port}`;
    observedUpstream.httpOrigins.length = 0;
    const apiRes = await httpGetText(port, '/api/v1/health', { Origin: sidecarOrigin });
    assertCheck(apiRes.status === 200, `/api/v1/health proxy expected 200, got ${apiRes.status}`);
    const apiJson = JSON.parse(apiRes.body);
    assertCheck(apiJson.ok === true && apiJson.version === '0.1.0-selftest', 'proxied /api/v1/health mismatch');
    assertCheck(
      observedUpstream.httpOrigins[observedUpstream.httpOrigins.length - 1] === sidecarOrigin,
      `HTTP proxy must preserve Origin ${sidecarOrigin}, got ${String(observedUpstream.httpOrigins[observedUpstream.httpOrigins.length - 1])}`,
    );

    const apiPortlessOrigin = await httpGetText(port, '/api/v1/health', { Origin: 'http://localhost' });
    assertCheck(apiPortlessOrigin.status === 403, 'portless localhost Origin on /api/v1 must fail with 403');
    const apiFileOrigin = await httpGetText(port, '/api/v1/health', { Origin: 'file://' });
    assertCheck(apiFileOrigin.status === 403, 'file:// Origin on /api/v1 must fail with 403');

    // 7. Verify WS /ws/v1/* reverse proxy preserves Origin and rejects bad/portless/file origins.
    observedUpstream.wsOrigins.length = 0;
    const wsOk = await testWebSocketUpgrade(port, '/ws/v1/devices/sim-01', sidecarOrigin);
    assertCheck(wsOk.statusLine.includes(' 101 ') && wsOk.echoed, 'WS upgrade proxy must succeed and echo');
    assertCheck(
      observedUpstream.wsOrigins[0] === sidecarOrigin,
      `WS proxy must preserve Origin ${sidecarOrigin}, got ${String(observedUpstream.wsOrigins[0])}`,
    );

    const wsBadOrigin = await testWebSocketUpgrade(port, '/ws/v1/devices/sim-01', 'https://evil.example');
    assertCheck(wsBadOrigin.statusLine.includes(' 403 '), 'cross-site WS Origin must be rejected with 403');

    const wsPortlessOrigin = await testWebSocketUpgrade(port, '/ws/v1/devices/sim-01', 'http://127.0.0.1');
    assertCheck(wsPortlessOrigin.statusLine.includes(' 403 '), 'portless loopback WS Origin must be rejected with 403');

    const wsFileOrigin = await testWebSocketUpgrade(port, '/ws/v1/devices/sim-01', 'file://');
    assertCheck(wsFileOrigin.statusLine.includes(' 403 '), 'file:// WS Origin must be rejected with 403');

    const summary = {
      ok: true,
      selftest: 'PASS',
      sidecar_port: port,
      mock_daemon_port: daemonPort,
      dist_available: healthOnJson.dist_available,
      checks: [
        'runtime_path_guard',
        'daemon_json_contract',
        'guidance_page_200',
        'health_200_no_token_leak',
        'daemon_spawn_sidecar_port_arg',
        'origin_portless_and_file_rejected',
        'bootstrap_same_origin_guard',
        'static_index_bootstrap_human_only',
        'static_assets_200',
        'path_traversal_blocked',
        'http_api_reverse_proxy_origin_preserved',
        'ws_upgrade_reverse_proxy_and_origin_guard',
      ],
    };
    console.log(JSON.stringify(summary));
  } finally {
    if (sidecar) await sidecar.close();
    if (mockDaemon) {
      await new Promise((resolveClose) => {
        mockDaemon.closeAllConnections?.();
        mockDaemon.close(() => resolveClose());
      });
    }
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

async function main() {
  if (process.argv.includes('--selftest')) {
    await runSelftest();
    return;
  }

  const server = new UnioDeckSidecarServer();
  const { port } = await server.start();
  console.error(`UnioDeck sidecar listening on http://127.0.0.1:${port}`);

  for (const sig of ['SIGINT', 'SIGTERM', 'SIGHUP']) {
    process.once(sig, () => {
      void server.close().finally(() => process.exit(0));
    });
  }
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  main().catch((err) => {
    console.error(`UnioDeck sidecar fatal error: ${err?.stack || err}`);
    process.exit(1);
  });
}
