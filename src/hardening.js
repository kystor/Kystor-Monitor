// 安全与性能加固的纯函数：限长、校验、白名单、限流、超时。
// 不依赖 Cloudflare 运行时，可直接单测。

export const SETTINGS_WHITELIST = new Set([
  'site_title', 'admin_title', 'theme', 'custom_bg', 'custom_css', 'custom_head',
  'custom_script', 'is_public', 'show_price', 'show_expire', 'show_bw', 'show_tf',
  'show_admin_btn', 'admin_path', 'asset_currency', 'seed_nodes', 'tg_notify',
  'tg_bot_token', 'tg_chat_id', 'auto_reset_traffic', 'report_interval',
  'ping_node_ct', 'ping_node_cu', 'ping_node_cm', 'frequency_mode',
  'report_interval_public', 'report_interval_idle', 'terminal_enabled',
  'terminal_max_sessions', 'terminal_idle_minutes', 'terminal_max_hours',
  'terminal_require_reauth', 'offline_threshold', 'alert_threshold', 'num_anim',
  'enable_popup', 'popup_content',
]);

const SETTING_CAPS = {
  custom_bg: 20_000_000, custom_css: 100_000, custom_head: 100_000,
  custom_script: 100_000, popup_content: 50_000, seed_nodes: 4_000,
  tg_bot_token: 256, tg_chat_id: 64, site_title: 200, admin_title: 200,
  admin_path: 100, asset_currency: 16, theme: 64,
};

// 只接受白名单键、字符串值并限长；返回 {settings} 或 {error}。
export function sanitizeSettings(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { error: '设置格式错误' };
  const settings = {};
  for (const [key, value] of Object.entries(input)) {
    if (!SETTINGS_WHITELIST.has(key)) return { error: '不允许的设置项：' + key };
    if (typeof value !== 'string' && typeof value !== 'number' && typeof value !== 'boolean') {
      return { error: '设置值格式错误：' + key };
    }
    const text = String(value);
    const cap = SETTING_CAPS[key] || 2_000;
    if (text.length > cap) return { error: '设置值过长：' + key };
    settings[key] = text;
  }
  if (settings.admin_path !== undefined) {
    const p = settings.admin_path.trim();
    if (!/^\/[A-Za-z0-9/_-]{0,99}$/.test(p) || p.includes('//')) return { error: '后台路径格式错误' };
    settings.admin_path = p;
  }
  return { settings };
}

const numText = (value, { min = 0, max = Number.MAX_SAFE_INTEGER, fallback = '0' } = {}) => {
  const n = Number(value);
  if (!Number.isFinite(n)) return fallback;
  return String(Math.min(max, Math.max(min, n)));
};
const pctText = (value) => numText(value, { min: 0, max: 100 });
const intText = (value, max = Number.MAX_SAFE_INTEGER) => {
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0) return '0';
  return String(Math.min(max, Math.floor(n)));
};
const text = (value, cap) => String(value ?? '').slice(0, cap);

// 节点上报字段限长与数值钳制，防止异常/恶意上报污染页面与账本。
export function sanitizeMetrics(raw) {
  const m = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const out = {
    cpu: pctText(m.cpu), ram: pctText(m.ram), disk: pctText(m.disk),
    load: text(m.load, 60), uptime: text(m.uptime, 60),
    ram_total: intText(m.ram_total), ram_used: intText(m.ram_used),
    swap_total: intText(m.swap_total), swap_used: intText(m.swap_used),
    disk_total: intText(m.disk_total), disk_used: intText(m.disk_used),
    net_rx: intText(m.net_rx), net_tx: intText(m.net_tx),
    net_in_speed: numText(m.net_in_speed), net_out_speed: numText(m.net_out_speed),
    os: text(m.os, 120), cpu_info: text(m.cpu_info, 200), arch: text(m.arch, 40),
    boot_time: text(m.boot_time, 40), boot_id: text(m.boot_id, 64),
    processes: intText(m.processes, 10_000_000),
    tcp_conn: intText(m.tcp_conn, 100_000_000), udp_conn: intText(m.udp_conn, 100_000_000),
    ip_v4: m.ip_v4 === '1' || m.ip_v4 === 1 ? '1' : '0',
    ip_v6: m.ip_v6 === '1' || m.ip_v6 === 1 ? '1' : '0',
    ping_ct: intText(m.ping_ct, 60_000), ping_cu: intText(m.ping_cu, 60_000),
    ping_cm: intText(m.ping_cm, 60_000), ping_bd: intText(m.ping_bd, 60_000),
    virt: text(m.virt, 40),
    agent_os: ['linux', 'debian', 'alpine', 'windows', 'container', 'auto'].includes(m.agent_os) ? m.agent_os : '',
    metrics_scope: m.metrics_scope === 'container' ? 'container' : '',
    net_interfaces: text(m.net_interfaces, 2_000),
  };
  if (typeof m.net_counters === 'string' && m.net_counters.length <= 65_536) {
    out.net_counters = m.net_counters;
  }
  return out;
}

// 未来时间戳会毒化流量账本（之后样本全被判重复），钳制到当前时间。
export function clampSampleTime(value, now = Date.now()) {
  const n = Number(value);
  if (!Number.isFinite(n) || n <= 0) return 0;
  return Math.min(Math.floor(n), now);
}

const PRIVATE_SERVER_KEYS = [
  'traffic_state', 'term_epoch', 'term_version', 'install_epoch',
  'traffic_revision', 'last_rx', 'last_tx', 'reset_month', 'is_hidden',
  'disk_quota_gb', 'reset_day',
];

// 公开接口的节点视图：不整行泄露，按展示开关决定价格/到期/带宽/流量配额。
export function publicServerView(server, sys) {
  if (!server) return server;
  const view = { ...server };
  for (const key of PRIVATE_SERVER_KEYS) delete view[key];
  if (String(sys.show_price) !== 'true') delete view.price;
  if (String(sys.show_expire) !== 'true') delete view.expire_date;
  if (String(sys.show_bw) !== 'true') delete view.bandwidth;
  if (String(sys.show_tf) !== 'true') delete view.traffic_limit;
  return view;
}

const HOSTNAME_RE = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

// Gossip 未授权入口：域名/数值/版本严格校验，未来版本拒绝，防污染与诱导外连。
export function validateGossip(payload, myDomain, now = Date.now()) {
  if (!payload || typeof payload !== 'object') return null;
  const domain = String(payload.domain || '').toLowerCase();
  if (!HOSTNAME_RE.test(domain) || domain === String(myDomain || '').toLowerCase()) return null;
  const version = Number(payload.version);
  if (!Number.isFinite(version) || version <= 0 || version > now + 300_000) return null;
  const known = Array.isArray(payload.known_peers)
    ? [...new Set(payload.known_peers.map((p) => String(p).toLowerCase())
        .filter((p) => HOSTNAME_RE.test(p) && p !== domain && p !== String(myDomain || '').toLowerCase()))].slice(0, 10)
    : [];
  return {
    domain,
    server_count: Math.min(1_000_000, Math.max(0, Math.floor(Number(payload.server_count) || 0))),
    total_asset: Math.min(1e12, Math.max(0, Number(payload.total_asset) || 0)),
    version: Math.floor(version),
    known_peers: known,
  };
}

// 简单内存限流（单 isolate 内有效，配合 PBKDF2 成本足够挡在线爆破）。
export function createRateLimiter({ max = 10, windowMs = 600_000 } = {}) {
  const hits = new Map();
  const prune = (key, now) => {
    const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (list.length) hits.set(key, list); else hits.delete(key);
    return list;
  };
  return {
    blocked(key, now = Date.now()) { return prune(key, now).length >= max; },
    fail(key, now = Date.now()) {
      const list = prune(key, now);
      list.push(now);
      hits.set(key, list);
      if (hits.size > 10_000) hits.delete(hits.keys().next().value);
    },
    clear(key) { hits.delete(key); },
  };
}

// 外部 fetch 统一超时，避免慢响应拖住 Worker。
export async function fetchWithTimeout(url, options = {}, timeoutMs = 8_000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// 读 JSON 并限制体积；超限返回 {error:'too_large'}，格式错误 {error:'invalid'}。
export async function readJsonBody(request, maxBytes) {
  const declared = Number(request.headers.get('Content-Length') || 0);
  if (declared > maxBytes) return { error: 'too_large' };
  let raw;
  try { raw = await request.text(); } catch { return { error: 'invalid' }; }
  if (raw.length > maxBytes) return { error: 'too_large' };
  if (!raw) return { data: {} };
  try { return { data: JSON.parse(raw) }; } catch { return { error: 'invalid' }; }
}
