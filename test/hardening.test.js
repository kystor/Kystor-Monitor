import test from 'node:test';
import assert from 'node:assert/strict';
import {
  sanitizeSettings, sanitizeMetrics, clampSampleTime, publicServerView,
  validateGossip, createRateLimiter, readJsonBody,
} from '../src/hardening.js';
import { deriveTelegramSecret, safeEqual } from '../src/terminal-auth.js';

test('设置白名单：拒绝未知键与超长值，校验后台路径', () => {
  assert.equal(sanitizeSettings({ site_title: '探针' }).settings.site_title, '探针');
  assert.match(sanitizeSettings({ alert_state: '{}' }).error, /不允许/);
  assert.match(sanitizeSettings({ cached_nodes_data: 'x' }).error, /不允许/);
  assert.match(sanitizeSettings({ site_title: 'x'.repeat(201) }).error, /过长/);
  assert.match(sanitizeSettings({ admin_path: 'admin' }).error, /路径/);
  assert.match(sanitizeSettings({ admin_path: '/a b' }).error, /路径/);
  assert.equal(sanitizeSettings({ admin_path: '/panel-1' }).settings.admin_path, '/panel-1');
  assert.match(sanitizeSettings(null).error, /格式/);
});

test('上报字段限长与数值钳制', () => {
  const m = sanitizeMetrics({
    cpu: '150', ram: '-5', os: 'x'.repeat(500), net_rx: '-1', ping_ct: '999999',
    ip_v4: 'yes', agent_os: 'evil', net_counters: 'x'.repeat(70_000),
  });
  assert.equal(m.cpu, '100');
  assert.equal(m.ram, '0');
  assert.equal(m.os.length, 120);
  assert.equal(m.net_rx, '0');
  assert.equal(m.ping_ct, '60000');
  assert.equal(m.ip_v4, '0');
  assert.equal(m.agent_os, '');
  assert.equal(m.net_counters, undefined);
  assert.equal(sanitizeMetrics(null).cpu, '0');
});

test('未来样本时间钳制到当前', () => {
  const now = 1_700_000_000_000;
  assert.equal(clampSampleTime(now + 86_400_000, now), now);
  assert.equal(clampSampleTime(now - 1000, now), now - 1000);
  assert.equal(clampSampleTime('bad', now), 0);
});

test('公开节点视图不泄露内部字段，价格到期按开关', () => {
  const server = {
    id: 'n1', name: '香港', price: '10元', expire_date: '2027-01-01',
    bandwidth: '1G', traffic_limit: '1T', traffic_state: '{}', term_epoch: 3,
    install_epoch: 2, is_hidden: 'false',
  };
  const hidden = publicServerView(server, { show_price: 'false', show_expire: 'false', show_bw: 'true', show_tf: 'true' });
  assert.equal(hidden.price, undefined);
  assert.equal(hidden.expire_date, undefined);
  assert.equal(hidden.bandwidth, '1G');
  assert.equal(hidden.traffic_state, undefined);
  assert.equal(hidden.term_epoch, undefined);
  assert.equal(hidden.install_epoch, undefined);
  const shown = publicServerView(server, { show_price: 'true', show_expire: 'true', show_bw: 'true', show_tf: 'true' });
  assert.equal(shown.price, '10元');
});

test('Gossip 校验域名、数值与未来版本', () => {
  const now = Date.now();
  const ok = validateGossip({ domain: 'peer.example.com', server_count: 3, total_asset: 10, version: now, known_peers: ['a.example.com', 'bad host', 'peer.example.com'] }, 'me.example.com', now);
  assert.equal(ok.domain, 'peer.example.com');
  assert.deepEqual(ok.known_peers, ['a.example.com']);
  assert.equal(validateGossip({ domain: 'me.example.com', version: now }, 'me.example.com', now), null);
  assert.equal(validateGossip({ domain: 'peer.example.com', version: now + 86_400_000 }, 'me.example.com', now), null);
  assert.equal(validateGossip({ domain: 'https://evil.com/x', version: now }, 'me.example.com', now), null);
  assert.equal(validateGossip({ domain: 'localhost', version: now }, 'me.example.com', now), null);
});

test('登录限流窗口内封顶、过期恢复、成功清除', () => {
  const limiter = createRateLimiter({ max: 3, windowMs: 1000 });
  const t = 10_000;
  limiter.fail('ip', t); limiter.fail('ip', t); limiter.fail('ip', t);
  assert.equal(limiter.blocked('ip', t), true);
  assert.equal(limiter.blocked('ip', t + 1001), false);
  limiter.fail('ip2', t); limiter.clear('ip2');
  assert.equal(limiter.blocked('ip2', t), false);
});

test('请求体体积上限', async () => {
  const big = new Request('https://test/x', { method: 'POST', body: JSON.stringify({ a: 'x'.repeat(5000) }) });
  assert.equal((await readJsonBody(big, 4096)).error, 'too_large');
  const ok = new Request('https://test/x', { method: 'POST', body: '{"a":1}' });
  assert.deepEqual((await readJsonBody(ok, 4096)).data, { a: 1 });
  const bad = new Request('https://test/x', { method: 'POST', body: 'not json' });
  assert.equal((await readJsonBody(bad, 4096)).error, 'invalid');
});

test('Telegram webhook 密钥派生稳定且与通信密钥绑定', async () => {
  const a = await deriveTelegramSecret({ API_SECRET: 'secret-a' });
  const b = await deriveTelegramSecret({ API_SECRET: 'secret-a' });
  const c = await deriveTelegramSecret({ API_SECRET: 'secret-b' });
  assert.equal(a, b);
  assert.notEqual(a, c);
  assert.match(a, /^[A-Za-z0-9_-]{1,256}$/);
  assert.equal(safeEqual(a, b), true);
  assert.equal(safeEqual(a, c), false);
});
