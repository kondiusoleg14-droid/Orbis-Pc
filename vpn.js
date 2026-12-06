// vpn.js — подписки, разбор ключей, конфиг sing-box и запуск ядра для браузера Orbis.
// Основано на Parser/Subscription/ConfigBuilder из VPN Hub (Android), упрощено под браузер:
// ядро работает локальным прокси (SOCKS) только для трафика Orbis, права администратора не нужны.
const { net: electronNet } = require('electron');
const nodeNet = require('net');
const fs = require('fs');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const UNSUPPORTED_NET = new Set(['xhttp', 'splithttp', 'kcp', 'mkcp', 'quic']);
const LINK_SCHEMES = new Set(['vless', 'vmess', 'trojan', 'ss', 'hysteria2', 'hy2', 'tuic', 'socks', 'socks5', 'socks5h']);
const CORE_TYPES = new Set(['vless', 'vmess', 'trojan', 'shadowsocks', 'hysteria2', 'tuic', 'socks']);
const UDP_TYPES = new Set(['hysteria2', 'hysteria', 'tuic']);

function safeDecode(s) { try { return decodeURIComponent(s); } catch (e) { return s; } }

function b64(s) {
  let t = String(s).trim().replace(/-/g, '+').replace(/_/g, '/');
  while (t.length % 4) t += '=';
  return Buffer.from(t, 'base64').toString('utf8');
}

function parseUrl(link) {
  try {
    const si = link.indexOf('://');
    const scheme = link.slice(0, si).toLowerCase();
    let rest = link.slice(si + 3);
    let frag = '';
    const hi = rest.indexOf('#');
    if (hi >= 0) { frag = safeDecode(rest.slice(hi + 1)); rest = rest.slice(0, hi); }
    let query = '';
    const qi = rest.indexOf('?');
    if (qi >= 0) { query = rest.slice(qi + 1); rest = rest.slice(0, qi); }
    let auth = rest.split('/')[0];
    if (scheme === 'ss' && !auth.includes('@')) auth = b64(auth); // старый формат ss://base64(method:pass@host:port)
    let user = null;
    const at = auth.lastIndexOf('@');
    if (at >= 0) { user = auth.slice(0, at); auth = auth.slice(at + 1); }
    let host; let port;
    if (auth.startsWith('[')) {
      const e = auth.indexOf(']');
      host = auth.slice(1, e);
      const p = auth.slice(e + 1);
      port = p.startsWith(':') ? parseInt(p.slice(1), 10) : 443;
    } else {
      const ci = auth.lastIndexOf(':');
      if (ci >= 0) { host = auth.slice(0, ci); port = parseInt(auth.slice(ci + 1), 10); } else { host = auth; port = 443; }
    }
    if (!host || !Number.isFinite(port)) return null;
    const q = {};
    for (const part of query.split('&')) {
      if (!part) continue;
      const i = part.indexOf('=');
      q[i < 0 ? part : part.slice(0, i)] = i < 0 ? '' : safeDecode(part.slice(i + 1));
    }
    if (user !== null && scheme !== 'ss') user = safeDecode(user);
    return { scheme, user, host, port, q, frag };
  } catch (e) { return null; }
}

function tlsOf(q, host, force) {
  const sec = q.security || (force ? 'tls' : 'none');
  if (sec === 'none') return null;
  const t = { enabled: true, server_name: q.sni || q.host || host };
  if (q.allowInsecure === '1' || q.insecure === '1') t.insecure = true;
  if (q.alpn) t.alpn = q.alpn.split(',');
  const fp = q.fp;
  if (fp) t.utls = { enabled: true, fingerprint: fp };
  if (sec === 'reality') {
    t.reality = { enabled: true, public_key: q.pbk || '', short_id: q.sid || '' };
    if (!fp) t.utls = { enabled: true, fingerprint: 'chrome' };
  }
  return t;
}

function transportOf(q) {
  const host = q.host || '';
  switch (q.type) {
    case 'ws': { const o = { type: 'ws', path: q.path || '/' }; if (host) o.headers = { Host: host }; return o; }
    case 'grpc': return { type: 'grpc', service_name: q.serviceName || '' };
    case 'httpupgrade': { const o = { type: 'httpupgrade', path: q.path || '/' }; if (host) o.host = host; return o; }
    case 'http': case 'h2': { const o = { type: 'http', path: q.path || '/' }; if (host) o.host = [host]; return o; }
    default: return null;
  }
}

function outboundFromLink(link, scheme) {
  if (scheme === 'vmess') {
    const j = JSON.parse(b64(link.slice(link.indexOf('://') + 3)));
    const netType = j.net || 'tcp';
    if (UNSUPPORTED_NET.has(netType)) return null;
    const q = {
      type: netType, host: j.host || '', path: j.path || '', security: j.tls === 'tls' ? 'tls' : 'none',
      sni: j.sni || '', alpn: j.alpn || '', fp: j.fp || '', serviceName: j.path || '',
    };
    const o = { type: 'vmess', server: j.add, server_port: parseInt(j.port, 10), uuid: j.id, security: j.scy || 'auto', alter_id: parseInt(j.aid, 10) || 0 };
    const t = tlsOf(q, j.add); if (t) o.tls = t;
    const tr = transportOf(q); if (tr) o.transport = tr;
    return o;
  }
  const u = parseUrl(link);
  if (!u) return null;
  if (UNSUPPORTED_NET.has(u.q.type)) return null;
  const base = { server: u.host, server_port: u.port };
  switch (scheme) {
    case 'vless': {
      const o = { type: 'vless', ...base, uuid: u.user || '', packet_encoding: 'xudp' };
      if (u.q.flow) o.flow = u.q.flow;
      const t = tlsOf(u.q, u.host); if (t) o.tls = t;
      const tr = transportOf(u.q); if (tr) o.transport = tr;
      return o;
    }
    case 'trojan': {
      const o = { type: 'trojan', ...base, password: u.user || '' };
      const t = tlsOf(u.q, u.host, true); if (t) o.tls = t;
      const tr = transportOf(u.q); if (tr) o.transport = tr;
      return o;
    }
    case 'ss': {
      const ui = u.user || '';
      const mp = ui.includes(':') ? safeDecode(ui) : b64(safeDecode(ui));
      const o = { type: 'shadowsocks', ...base, method: mp.slice(0, mp.indexOf(':')), password: mp.slice(mp.indexOf(':') + 1) };
      if (u.q.plugin) {
        const parts = u.q.plugin.split(';');
        const name = parts[0] === 'simple-obfs' ? 'obfs-local' : parts[0];
        if (name !== 'obfs-local' && name !== 'v2ray-plugin') return null;
        o.plugin = name;
        const opts = parts.slice(1).join(';');
        if (opts) o.plugin_opts = opts;
      }
      return o;
    }
    case 'hysteria2': case 'hy2': {
      const o = { type: 'hysteria2', ...base, password: u.user || '' };
      const t = tlsOf(u.q, u.host, true); if (t) o.tls = t;
      if (u.q.obfs) o.obfs = { type: u.q.obfs, password: u.q['obfs-password'] || '' };
      const ports = u.q.mport || u.q.ports;
      if (ports) o.server_ports = ports.split(',').map((x) => x.trim().replace('-', ':')).filter(Boolean);
      if (parseInt(u.q.upmbps, 10)) o.up_mbps = parseInt(u.q.upmbps, 10);
      if (parseInt(u.q.downmbps, 10)) o.down_mbps = parseInt(u.q.downmbps, 10);
      return o;
    }
    case 'tuic': {
      const ui = u.user || '';
      const ci = ui.indexOf(':');
      const o = { type: 'tuic', ...base, uuid: ci < 0 ? ui : ui.slice(0, ci), password: ci < 0 ? '' : ui.slice(ci + 1) };
      if (u.q.congestion_control) o.congestion_control = u.q.congestion_control;
      if (u.q.udp_relay_mode === 'native' || u.q.udp_relay_mode === 'quic') o.udp_relay_mode = u.q.udp_relay_mode;
      const ins = (u.q.allow_insecure === '1' || u.q.allowInsecure === '1' || u.q.insecure === '1') ? '1' : '0';
      const t = tlsOf({ ...u.q, alpn: u.q.alpn || 'h3', insecure: ins }, u.host, true); if (t) o.tls = t;
      return o;
    }
    case 'socks': case 'socks5': case 'socks5h': {
      const o = { type: 'socks', ...base, version: '5' };
      const ui = u.user || '';
      if (ui) {
        let up = ui;
        if (!ui.includes(':')) { try { up = b64(ui); } catch (e) { up = ui; } }
        const ci = up.indexOf(':');
        o.username = ci < 0 ? up : up.slice(0, ci);
        o.password = ci < 0 ? '' : up.slice(ci + 1);
      }
      return o;
    }
    default: return null;
  }
}

function isPlaceholder(ob) {
  const h = String(ob.server || '').trim().toLowerCase();
  return !h || h === 'localhost' || h === '0.0.0.0' || h === '::' || h === '::1' || h.startsWith('127.') || (ob.server_port || 0) <= 1;
}

function fromLink(link) {
  const i = link.indexOf('://');
  if (i < 0) return null;
  const scheme = link.slice(0, i).toLowerCase();
  if (!LINK_SCHEMES.has(scheme)) return null;
  let ob = null;
  try { ob = outboundFromLink(link, scheme); } catch (e) { ob = null; }
  if (!ob || isPlaceholder(ob)) return null;
  let name = '';
  if (scheme === 'vmess') { try { name = JSON.parse(b64(link.slice(i + 3))).ps || ''; } catch (e) { name = ''; } }
  else { const u = parseUrl(link); name = (u && u.frag) || ''; }
  return { name: name || ob.server, ob };
}

function parseSubscription(body) {
  const t = String(body).trim().replace(/^\uFEFF/, '');
  const out = [];
  if (t.startsWith('{') || t.startsWith('[')) {
    let j;
    try { j = JSON.parse(t); } catch (e) { return out; }
    const cfgs = Array.isArray(j) ? j : [j];
    for (const cfg of cfgs) {
      const obs = (cfg && Array.isArray(cfg.outbounds)) ? cfg.outbounds : [];
      for (const ob of obs) {
        if (!ob || !CORE_TYPES.has(ob.type) || ob._net || isPlaceholder(ob)) continue;
        const copy = { ...ob }; const name = copy.tag || copy.type; delete copy.tag;
        out.push({ name, ob: copy });
      }
    }
    return out;
  }
  let text = t;
  if (!t.includes('://')) { try { text = b64(t); } catch (e) { text = t; } }
  for (const line of text.split(/\r?\n/)) { const s = fromLink(line.trim()); if (s) out.push(s); }
  return out;
}

function dedupe(list) {
  const seen = new Set(); const out = [];
  for (const s of list) { const k = JSON.stringify(s.ob); if (!seen.has(k)) { seen.add(k); out.push(s); } }
  return out;
}

function extractSubUrl(t) {
  const s = t.trim(); const l = s.toLowerCase();
  if (l.startsWith('http://') || l.startsWith('https://')) return s;
  const prefixes = ['happ://add/', 'hiddify://import/', 'sing-box://import-remote-profile?url=', 'v2rayng://install-sub?url=', 'v2box://install-sub?url=', 'clash://install-config?url=', 'clashmeta://install-config?url=', 'streisand://import/'];
  for (const p of prefixes) if (l.startsWith(p)) return safeDecode(s.slice(p.length)).split('#')[0];
  return null;
}

/** Загружает подписку: пробует несколько «User-Agent», как VPN Hub, и берёт ответ с наибольшим числом рабочих ключей. */
async function fetchSubscription(url, hwid) {
  let best = []; const diag = [];
  for (const ua of ['Happ/2.7.0', 'sing-box/1.11.4', 'v2rayN/6.45']) {
    try {
      const res = await electronNet.fetch(url, {
        headers: { 'User-Agent': ua, 'x-hwid': hwid, 'x-device-os': 'Windows', 'x-ver-os': '11', 'x-device-model': 'PC' },
      });
      if (!res.ok) { diag.push(ua.split('/')[0] + ': HTTP ' + res.status); continue; }
      const list = parseSubscription(await res.text());
      diag.push(ua.split('/')[0] + ': ключей ' + list.length);
      if (list.length > best.length) best = list;
    } catch (e) { diag.push(ua.split('/')[0] + ': ' + (e.message || e)); }
  }
  return { servers: best, diag: diag.join('; ') };
}

function loadServers(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')).servers || []; } catch (e) { return []; }
}
function saveServers(file, servers) {
  try { fs.writeFileSync(file, JSON.stringify({ updated: Date.now(), servers })); } catch (e) { /* ignore */ }
}

/** Конфиг sing-box: локальный mixed-прокси, у каждой группы сайтов свой urltest (сам выбирает быстрейший сервер именно для этих сайтов). */
function buildConfig(servers, cfg, port) {
  const usable = servers.filter((s) => s && s.ob && !isPlaceholder(s.ob));
  if (!usable.length) throw new Error('Нет серверов');
  const tcp = usable.filter((s) => !UDP_TYPES.has(s.ob.type)); // UDP-протоколы часто режутся провайдером
  let pool = (tcp.length ? tcp : usable).slice(0, 16);
  if (cfg.server) { // выбран конкретный сервер вручную
    const one = usable.find((x) => x.name === cfg.server);
    if (one) pool = [one];
  }
  const outbounds = []; const tags = [];
  pool.forEach((s, i) => {
    const ob = JSON.parse(JSON.stringify(s.ob));
    ob.tag = 's-' + i;
    if (ob.tls && ob.tls.enabled && !ob.tls.reality && !UDP_TYPES.has(ob.type) && !ob.tls.utls) {
      ob.tls.utls = { enabled: true, fingerprint: 'chrome' };
    }
    outbounds.push(ob); tags.push(ob.tag);
  });
  const urltest = (tag, test) => ({
    type: 'urltest', tag, outbounds: tags, url: test || 'https://www.gstatic.com/generate_204',
    interval: '3m', tolerance: 300, interrupt_exist_connections: false,
  });
  outbounds.push(urltest('main'));
  outbounds.push({ type: 'direct', tag: 'direct' });

  const rules = [{ ip_is_private: true, outbound: 'direct' }];
  (cfg.groups || []).forEach((g, i) => {
    const domains = (g.domains || []).map((d) => String(d).trim().toLowerCase()).filter(Boolean);
    if (g.enabled === false || !domains.length) return;
    const tag = 'g-' + i;
    outbounds.push(urltest(tag, g.test));
    rules.push({ domain_suffix: domains, outbound: tag });
  });
  if (cfg.ruDirect !== false) rules.push({ domain_suffix: ['ru', 'su', 'xn--p1ai'], outbound: 'direct' });

  return {
    log: { level: 'warn', timestamp: true },
    inbounds: [{ type: 'mixed', tag: 'in', listen: '127.0.0.1', listen_port: port }],
    outbounds,
    route: { rules, final: cfg.allVpn ? 'main' : 'direct' },
  };
}

function singBoxPath() {
  const list = [];
  if (process.resourcesPath) list.push(path.join(process.resourcesPath, 'bin', 'sing-box.exe'));
  list.push(path.join(__dirname, 'bin', 'sing-box.exe'));
  return list.find((p) => fs.existsSync(p)) || null;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = nodeNet.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => resolve(p)); });
  });
}

function waitPort(port, ms) {
  const t0 = Date.now();
  return new Promise((resolve) => {
    const tryOnce = () => {
      const s = nodeNet.connect({ port, host: '127.0.0.1' });
      s.once('connect', () => { s.destroy(); resolve(true); });
      s.once('error', () => { s.destroy(); if (Date.now() - t0 > ms) resolve(false); else setTimeout(tryOnce, 150); });
    };
    tryOnce();
  });
}

function check(exe, cfgPath) {
  const r = spawnSync(exe, ['check', '-c', cfgPath], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  if (r.error) return { ok: false, text: String(r.error.message || r.error) };
  if (r.status === 0) return { ok: true, text: '' };
  return { ok: false, text: String(r.stderr || r.stdout || 'ошибка конфига').trim().slice(0, 400) };
}

function run(exe, cfgPath, onLine, onExit) {
  const child = spawn(exe, ['run', '-c', cfgPath], { windowsHide: true });
  const feed = (d) => String(d).split(/\r?\n/).filter(Boolean).forEach((l) => onLine(l));
  child.stdout.on('data', feed);
  child.stderr.on('data', feed);
  child.on('exit', (code) => onExit(code));
  child.on('error', (e) => { onLine(String(e.message || e)); onExit(-1); });
  return child;
}

module.exports = { fromLink, parseSubscription, dedupe, extractSubUrl, fetchSubscription, loadServers, saveServers, buildConfig, singBoxPath, freePort, waitPort, check, run };
