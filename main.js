const { app, BrowserWindow, WebContentsView, ipcMain, Menu, clipboard, nativeTheme, session, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const vpn = require('./vpn');

process.on('uncaughtException', (err) => {
  try { dialog.showErrorBox('Orbis: ошибка', String((err && err.stack) || err)); } catch (e) { /* ignore */ }
});

const TAB_H = 44;   // высота полосы вкладок (должна совпадать с CSS в ui.html)
const TOOL_H = 48;  // высота панели адреса (должна совпадать с CSS)
const PARTITION = 'persist:orbis';

// Orbis представляется обычным Chrome строкой User-Agent. Заголовки Client Hints можно подменить
// отдельным переключателем в настройках (по умолчанию выключено).
const CHROME_FULL = process.versions.chrome;
const CHROME_MAJOR = CHROME_FULL.split('.')[0];
const CHROME_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/' + CHROME_MAJOR + '.0.0.0 Safari/537.36';
const UA_META = {
  brands: [
    { brand: 'Chromium', version: CHROME_MAJOR },
    { brand: 'Google Chrome', version: CHROME_MAJOR },
    { brand: 'Not?A_Brand', version: '99' },
  ],
  fullVersionList: [
    { brand: 'Chromium', version: CHROME_FULL },
    { brand: 'Google Chrome', version: CHROME_FULL },
    { brand: 'Not?A_Brand', version: '99.0.0.0' },
  ],
  fullVersion: CHROME_FULL,
  platform: 'Windows',
  platformVersion: '15.0.0',
  architecture: 'x86',
  model: '',
  mobile: false,
  bitness: '64',
  wow64: false,
};
const SEC_CH_UA = '"Chromium";v="' + CHROME_MAJOR + '", "Google Chrome";v="' + CHROME_MAJOR + '", "Not?A_Brand";v="99"';
const SEC_CH_UA_FULL = '"Chromium";v="' + CHROME_FULL + '", "Google Chrome";v="' + CHROME_FULL + '", "Not?A_Brand";v="99.0.0.0"';

function installHeaderRewrite(ses) {
  ses.webRequest.onBeforeSendHeaders((details, cb) => {
    const h = details.requestHeaders;
    if (settings.chromeHints) {
      for (const k of Object.keys(h)) {
        const l = k.toLowerCase();
        if (l === 'sec-ch-ua') h[k] = SEC_CH_UA;
        else if (l === 'sec-ch-ua-full-version-list') h[k] = SEC_CH_UA_FULL;
      }
    }
    cb({ requestHeaders: h });
  });
}
const INCOG = 'orbis-incognito'; // без «persist:» — хранится только в памяти

// ---------- настройки ----------
// Списки хранятся в закодированном виде (в коде и в файле настроек), чтобы их не было видно «на глаз».
const decodeLists = (b) => JSON.parse(Buffer.from(b, 'base64').toString('utf8'));
const encodeLists = (o) => Buffer.from(JSON.stringify(o), 'utf8').toString('base64');
const BAD_TLDS = decodeLists('WyJ4eHgiLCAicG9ybiIsICJzZXgiLCAiYWR1bHQiXQ==');
const DEFAULT_PRIV = decodeLists('eyJrZXl3b3JkcyI6IFsi0L/QvtGA0L3QviIsICJwb3JuIiwgItGF0LXQvdGC0LDQuSIsICJoZW50YWkiLCAieHh4IiwgItGN0YDQvtGC0LjRh9C10YHQuiIsICJlcm90aWMiLCAib25seWZhbnMiLCAibnNmdyIsICJydWxlMzQiLCAi0LLQtdCx0LrQsNC8IiwgImNhbWdpcmwiXSwgImRvbWFpbnMiOiBbInBvcm5odWIuY29tIiwgInh2aWRlb3MuY29tIiwgInhueHguY29tIiwgInhoYW1zdGVyLmNvbSIsICJyZWR0dWJlLmNvbSIsICJ5b3Vwb3JuLmNvbSIsICJzcGFua2JhbmcuY29tIiwgImVwb3JuZXIuY29tIiwgImNoYXR1cmJhdGUuY29tIiwgInN0cmlwY2hhdC5jb20iLCAicnVsZTM0Lnh4eCIsICJuaGVudGFpLm5ldCIsICJlLWhlbnRhaS5vcmciLCAiaGFuaW1lLnR2IiwgIm9ubHlmYW5zLmNvbSIsICJtb3RoZXJsZXNzLmNvbSIsICJ0bmFmbGl4LmNvbSIsICJwb3JuLmNvbSJdfQ==');

const DEFAULT_GROUPS = [
  { name: 'YouTube', enabled: true, test: 'https://www.youtube.com/generate_204',
    domains: ['youtube.com', 'youtu.be', 'googlevideo.com', 'ytimg.com', 'ggpht.com', 'youtube-nocookie.com'] },
  { name: 'Instagram', enabled: true,
    domains: ['instagram.com', 'cdninstagram.com', 'fbcdn.net', 'facebook.com', 'fb.com'] },
  { name: 'Discord', enabled: true,
    domains: ['discord.com', 'discord.gg', 'discordapp.com', 'discordapp.net', 'discord.media', 'discordcdn.com'] },
  { name: 'Telegram', enabled: true,
    domains: ['telegram.org', 't.me', 'telegram.me', 'telesco.pe', 'tdesktop.com'] },
  { name: 'X / Twitter', enabled: true,
    domains: ['twitter.com', 'x.com', 'twimg.com', 't.co'] },
];

const DEFAULTS = {
  theme: 'dark',                 // system | dark | amoled | light
  accent: '#9b7bff',
  searchUrl: 'https://www.google.com/search?q=',
  home: '',                      // пусто = стартовая страница Orbis
  shortcuts: [
    { name: 'Google', url: 'https://www.google.com' },
    { name: 'YouTube', url: 'https://www.youtube.com' },
    { name: 'Discord', url: 'https://discord.com/app' },
  ],
  privacy: {
    auto: true,                  // автоочистка следов (настройка спрятана в интерфейсе)
    mode: 'all',                 // all = стереть всю историю, entry = только запись об этом
    ...DEFAULT_PRIV,
  },
  vpn: {
    enabled: false,
    input: '',                   // ссылка подписки или ключи, по одному в строке
    server: null,                // null = авто (лучший из всех), иначе имя сервера
    allVpn: false,               // весь трафик браузера через VPN
    ruDirect: true,              // .ru/.su/.рф напрямую
    groups: DEFAULT_GROUPS,
  },
  noPasskeys: true,              // скрывать от страниц WebAuthn (убирает окно «Выберите ключ доступа»)
  chromeHints: false,            // подменять заголовки Client Hints на «Google Chrome» (может помочь с входом в Google)
  hwid: '',
};
let settings = JSON.parse(JSON.stringify(DEFAULTS));
let settingsFile = '';
let historyFile = '';
let serversFile = '';

function loadSettings() {
  try {
    const raw = JSON.parse(fs.readFileSync(settingsFile, 'utf8'));
    const pr = raw.privacy || {};
    let lists = {};
    if (pr.enc) { try { lists = decodeLists(pr.enc); } catch (e) { lists = {}; } }
    else { lists = { keywords: pr.keywords, domains: pr.domains }; } // старый формат без кодирования
    settings = {
      ...DEFAULTS, ...raw,
      privacy: {
        ...DEFAULTS.privacy,
        auto: pr.auto !== undefined ? pr.auto : DEFAULTS.privacy.auto,
        mode: pr.mode || DEFAULTS.privacy.mode,
        keywords: Array.isArray(lists.keywords) ? lists.keywords : DEFAULTS.privacy.keywords,
        domains: Array.isArray(lists.domains) ? lists.domains : DEFAULTS.privacy.domains,
      },
      vpn: { ...DEFAULTS.vpn, ...(raw.vpn || {}) },
    };
  } catch (e) {
    settings = JSON.parse(JSON.stringify(DEFAULTS));
  }
  if (!settings.hwid) settings.hwid = crypto.randomBytes(8).toString('hex');
  rebuildKw();
  saveSettings(); // перезаписываем файл уже в закодированном виде
}
function saveSettings() {
  try {
    const out = { ...settings };
    const p = settings.privacy || {};
    out.privacy = { auto: p.auto, mode: p.mode, enc: encodeLists({ keywords: p.keywords || [], domains: p.domains || [] }) };
    fs.writeFileSync(settingsFile, JSON.stringify(out, null, 2));
  } catch (e) { /* ignore */ }
}

// ---------- история и автоочистка ----------
let history = [];   // { t, url, title }
let saveTimer = null;
let kwRe = null;

function loadHistory() {
  try { history = JSON.parse(fs.readFileSync(historyFile, 'utf8')); if (!Array.isArray(history)) history = []; } catch (e) { history = []; }
}
function saveHistoryNow() {
  clearTimeout(saveTimer); saveTimer = null;
  try { fs.writeFileSync(historyFile, JSON.stringify(history)); } catch (e) { /* ignore */ }
}
function saveHistorySoon() {
  if (saveTimer) return;
  saveTimer = setTimeout(saveHistoryNow, 1500);
}

const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
function rebuildKw() {
  const kws = (settings.privacy.keywords || []).map((s) => String(s).trim()).filter(Boolean);
  kwRe = kws.length ? new RegExp('(^|[^\\p{L}\\p{N}])(?:' + kws.map(escapeRe).join('|') + ')', 'iu') : null;
}

/** Возвращает false или причину: 'domain' | 'query' | 'title'. */
function checkSensitive(rawUrl, title) {
  const p = settings.privacy;
  if (!p || !p.auto) return false;
  if (title && kwRe && kwRe.test(title)) return 'title';
  let u;
  try { u = new URL(rawUrl); } catch (e) { return false; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  const host = u.hostname.toLowerCase().replace(/^www\./, '');
  const domains = (p.domains || []).map((d) => String(d).trim().toLowerCase()).filter(Boolean);
  if (domains.some((d) => host === d || host.endsWith('.' + d))) return 'domain';
  if (BAD_TLDS.some((t) => host.endsWith('.' + t))) return 'domain';
  const hostKw = (p.keywords || []).map((k) => String(k).trim().toLowerCase()).filter((k) => k.length >= 4 && /^[a-z0-9-]+$/.test(k));
  if (hostKw.some((k) => host.includes(k))) return 'domain';
  if (kwRe) {
    for (const key of ['q', 'query', 'text', 'search_query', 'p', 'wd', 'k', 'keyword', 's']) {
      const v = u.searchParams.get(key);
      if (v && kwRe.test(v)) return 'query';
    }
  }
  return false;
}

async function wipeTraces(tab, url, kind) {
  const p = settings.privacy;
  if (p.mode === 'all') history = [];
  else history = history.filter((e) => !checkSensitive(e.url, e.title));
  saveHistoryNow();
  const ses = session.fromPartition(PARTITION);
  try {
    if (kind === 'domain') await ses.clearStorageData({ origin: new URL(url).origin });
    await ses.clearCache();
  } catch (e) { /* ignore */ }
  try { if (tab && tab.view) tab.view.webContents.navigationHistory.clear(); } catch (e) { /* ignore */ }
  if (win && !win.isDestroyed()) win.webContents.send('history-changed');
}

function onVisit(tab, url, title) {
  if (tab.incognito) return;
  const hit = checkSensitive(url, title);
  if (hit) { wipeTraces(tab, url, hit); return; }
  if (!/^https?:/i.test(url)) return;
  const last = history[history.length - 1];
  if (last && last.url === url) { if (title) last.title = title; }
  else history.push({ t: Date.now(), url, title: title || '' });
  if (history.length > 3000) history = history.slice(-3000);
  saveHistorySoon();
}

// ---------- вкладки ----------
let win = null;
let tabs = [];
let activeId = null;
let nextId = 1;
let overlay = false; // true, когда в интерфейсе открыто меню или панель: страницу временно прячем

const active = () => tabs.find((t) => t.id === activeId);

function toUrl(input) {
  const s = String(input || '').trim();
  if (!s) return 'https://www.google.com';
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) return s;
  if (/^localhost(:\d+)?(\/.*)?$/i.test(s)) return 'http://' + s;
  if (!/\s/.test(s) && s.includes('.')) return 'https://' + s;
  return settings.searchUrl + encodeURIComponent(s);
}

function newTab(url, incognito) {
  const tab = {
    id: nextId++, view: null, home: true, incognito: !!incognito,
    title: 'Новая вкладка', url: '', favicon: '',
    loading: false, canBack: false, canForward: false, fs: false,
  };
  tabs.push(tab);
  activeId = tab.id;
  if (url) navigate(tab, url);
  else sync();
  return tab;
}

function refreshNav(tab) {
  if (!tab.view) return;
  const h = tab.view.webContents.navigationHistory;
  tab.canBack = h.canGoBack();
  tab.canForward = h.canGoForward();
}

function createView(tab) {
  const view = new WebContentsView({
    webPreferences: {
      partition: tab.incognito ? INCOG : PARTITION,
      contextIsolation: true,
      sandbox: true,
      preload: path.join(__dirname, 'page-preload.js'),
      additionalArguments: settings.noPasskeys ? ['--orbis-nopk=1'] : [],
    },
  });
  const wc = view.webContents;

  wc.setWindowOpenHandler(({ url }) => { newTab(url, tab.incognito); return { action: 'deny' }; });
  wc.on('page-title-updated', (e, title) => {
    tab.title = title;
    if (!tab.incognito) {
      const hit = checkSensitive('', title);
      if (hit) wipeTraces(tab, tab.url, hit);
      else { const last = history[history.length - 1]; if (last && last.url === tab.url) { last.title = title; saveHistorySoon(); } }
    }
    sync();
  });
  wc.on('page-favicon-updated', (e, favs) => { tab.favicon = (favs && favs[0]) || ''; sync(); });
  wc.on('did-start-loading', () => { tab.loading = true; sync(); });
  wc.on('did-stop-loading', () => { tab.loading = false; refreshNav(tab); sync(); });
  wc.on('did-navigate', (e, url) => {
    if (url.startsWith('data:')) { refreshNav(tab); sync(); return; }
    tab.url = url; onVisit(tab, url, tab.title); refreshNav(tab); sync();
  });
  wc.on('did-fail-load', (e, code, desc, failedUrl, isMain) => {
    if (!isMain || code === -3 || failedUrl.startsWith('data:')) return;
    const esc = (x) => String(x).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    const html = '<meta charset="utf-8"><body style="background:#0e0e14;color:#edebfa;font-family:Segoe UI,sans-serif;padding:70px;user-select:text">' +
      '<h2 style="font-weight:600">Не удалось открыть страницу</h2>' +
      '<p style="opacity:.65;word-break:break-all">' + esc(failedUrl) + '</p>' +
      '<p style="color:#ff9a9a">' + esc(desc) + ' (' + code + ')</p>' +
      '<p style="opacity:.6">Если включён VPN Orbis, проверь его в настройках или выключи и попробуй снова.</p>';
    wc.loadURL('data:text/html;charset=utf-8,' + encodeURIComponent(html)).catch(() => {});
  });
  wc.on('did-navigate-in-page', (e, url, isMain) => {
    if (isMain) { tab.url = url; onVisit(tab, url, tab.title); refreshNav(tab); sync(); }
  });
  wc.on('context-menu', (e, p) => {
    const items = [];
    if (p.linkURL) {
      items.push(
        { label: 'Открыть в новой вкладке', click: () => newTab(p.linkURL, tab.incognito) },
        { label: 'Копировать адрес ссылки', click: () => clipboard.writeText(p.linkURL) },
        { type: 'separator' },
      );
    }
    if (p.isEditable) {
      items.push({ role: 'cut', label: 'Вырезать' }, { role: 'copy', label: 'Копировать' },
        { role: 'paste', label: 'Вставить' }, { role: 'selectAll', label: 'Выделить всё' });
    } else if (p.selectionText) {
      items.push({ role: 'copy', label: 'Копировать' });
    }
    items.push(
      { type: 'separator' },
      { label: 'Назад', enabled: tab.canBack, click: () => wc.navigationHistory.goBack() },
      { label: 'Вперёд', enabled: tab.canForward, click: () => wc.navigationHistory.goForward() },
      { label: 'Обновить', click: () => wc.reload() },
      { type: 'separator' },
      { label: 'Просмотреть код', click: () => wc.inspectElement(p.x, p.y) },
    );
    if (win) Menu.buildFromTemplate(items).popup({ window: win });
  });
  // Полноэкранный режим видео: окно уходит в полный экран, страница занимает всё окно (без вкладок и панели).
  wc.on('enter-html-full-screen', () => { tab.fs = true; if (win) win.setFullScreen(true); layout(); });
  wc.on('leave-html-full-screen', () => { tab.fs = false; if (win) win.setFullScreen(false); layout(); });
  tab.view = view;
}

function navigate(tab, input) {
  const url = toUrl(input);
  tab.home = false;
  tab.url = url;
  if (!tab.incognito) {
    const hit = checkSensitive(url, '');
    if (hit) wipeTraces(tab, url, hit);
  }
  tab.title = url.replace(/^[a-z]+:\/\//i, '').replace(/^www\./, '');
  const fresh = !tab.view;
  if (fresh) createView(tab);
  tab.view.webContents.loadURL(url).catch(() => {});
  sync();
}

function goHome(tab) {
  if (!settings.home.trim()) { tab.home = true; sync(); }
  else navigate(tab, settings.home);
}

async function wipeIncognito() {
  const ses = session.fromPartition(INCOG);
  try { await ses.clearStorageData(); await ses.clearCache(); } catch (e) { /* ignore */ }
}

function closeTab(id) {
  const i = tabs.findIndex((t) => t.id === id);
  if (i < 0) return;
  const t = tabs[i];
  if (t.view) {
    if (win && win.contentView.children.includes(t.view)) win.contentView.removeChildView(t.view);
    try { t.view.webContents.close(); } catch (e) { /* ignore */ }
  }
  if (t.fs && win) win.setFullScreen(false);
  tabs.splice(i, 1);
  if (t.incognito && !tabs.some((x) => x.incognito)) wipeIncognito();
  if (tabs.length === 0) { newTab(); return; }
  if (activeId === id) activeId = tabs[Math.min(i, tabs.length - 1)].id;
  sync();
}

function switchTab(id) {
  if (tabs.some((t) => t.id === id)) { activeId = id; sync(); }
}

function layout() {
  if (!win || win.isDestroyed()) return;
  const [w, h] = win.getContentSize();
  for (const t of tabs) {
    if (!t.view) continue;
    const show = t.id === activeId && !t.home && !overlay;
    const attached = win.contentView.children.includes(t.view);
    if (show) {
      if (!attached) win.contentView.addChildView(t.view);
      const top = t.fs ? 0 : TAB_H + TOOL_H;
      t.view.setBounds({ x: 0, y: top, width: w, height: Math.max(0, h - top) });
    } else if (attached) {
      win.contentView.removeChildView(t.view);
    }
  }
}

function sync() {
  layout();
  if (!win || win.isDestroyed()) return;
  win.webContents.send('state', {
    activeId,
    tabs: tabs.map((t) => ({
      id: t.id,
      title: t.home ? (t.incognito ? 'Приватная вкладка' : 'Новая вкладка') : (t.title || t.url),
      url: t.home ? '' : t.url,
      favicon: t.home ? '' : t.favicon,
      loading: t.loading, canBack: t.canBack, canForward: t.canForward, home: t.home, incognito: t.incognito,
    })),
  });
}

function nav(kind) {
  const t = active();
  if (!t) return;
  if (kind === 'home') { goHome(t); return; }
  if (kind === 'forward' && t.home && t.view) { t.home = false; sync(); return; }
  if (!t.view) return;
  const wc = t.view.webContents;
  if (kind === 'back') {
    if (wc.navigationHistory.canGoBack()) wc.navigationHistory.goBack();
    else { t.home = true; sync(); }
  } else if (kind === 'forward') {
    if (wc.navigationHistory.canGoForward()) wc.navigationHistory.goForward();
  } else if (kind === 'reload') {
    wc.reload();
  } else if (kind === 'stop') {
    wc.stop();
  }
}

// ---------- VPN (sing-box как локальный прокси для Orbis) ----------
let vpnProc = null;
let vpnPort = 0;
let vpnState = { running: false, busy: false, servers: 0, message: 'Выключен', log: '' };
const vpnLog = [];

function pushVpn() {
  if (win && !win.isDestroyed()) win.webContents.send('vpn', vpnState);
}
function setVpn(patch) { vpnState = { ...vpnState, ...patch }; pushVpn(); }

async function applyProxy() {
  const rules = vpnState.running && vpnPort
    ? { proxyRules: 'socks5://127.0.0.1:' + vpnPort, proxyBypassRules: '<local>' }
    : { mode: 'system' };
  for (const part of [PARTITION, INCOG]) {
    const s = session.fromPartition(part);
    try { await s.setProxy(rules); await s.closeAllConnections(); } catch (e) { /* ignore */ }
  }
}

function vpnKill() {
  if (vpnProc) { try { vpnProc.kill(); } catch (e) { /* ignore */ } vpnProc = null; }
}

async function vpnStop() {
  vpnKill();
  vpnPort = 0;
  setVpn({ running: false, busy: false, message: 'Выключен' });
  await applyProxy();
}

async function vpnStart() {
  vpnKill();
  setVpn({ busy: true, running: false, message: 'Запускаю…' });
  const servers = vpn.loadServers(serversFile);
  if (!servers.length) {
    setVpn({ busy: false, servers: 0, message: 'Нет серверов: вставь подписку и нажми «Сохранить и обновить серверы»' });
    return false;
  }
  const exe = vpn.singBoxPath();
  if (!exe) { setVpn({ busy: false, message: 'Ядро sing-box не найдено в этой сборке' }); return false; }
  let port; let cfg;
  try {
    port = await vpn.freePort();
    cfg = vpn.buildConfig(servers, settings.vpn, port);
  } catch (e) { setVpn({ busy: false, message: 'Не удалось собрать конфиг: ' + (e.message || e) }); return false; }
  const cfgPath = path.join(app.getPath('userData'), 'singbox.json');
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));
  const chk = vpn.check(exe, cfgPath);
  if (!chk.ok) { setVpn({ busy: false, message: 'Ядро не приняло конфиг: ' + chk.text }); return false; }
  vpnLog.length = 0;
  vpnProc = vpn.run(exe, cfgPath, (line) => { vpnLog.push(line); if (vpnLog.length > 20) vpnLog.shift(); },
    (code) => {
      if (vpnProc) {
        vpnProc = null; vpnPort = 0;
        setVpn({ running: false, busy: false, message: 'Ядро остановилось (код ' + code + '). ' + vpnLog.slice(-2).join(' ') });
        applyProxy();
      }
    });
  const ok = await vpn.waitPort(port, 5000);
  if (!ok) {
    vpnKill();
    setVpn({ busy: false, running: false, message: 'Ядро не запустилось. ' + vpnLog.slice(-2).join(' ') });
    return false;
  }
  vpnPort = port;
  setVpn({ running: true, busy: false, servers: servers.length, message: 'Работает · серверов: ' + servers.length });
  await applyProxy();
  return true;
}

async function vpnRefresh() {
  setVpn({ busy: true, message: 'Обновляю серверы…' });
  const lines = String(settings.vpn.input || '').split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  let all = []; const notes = [];
  for (const line of lines) {
    const subUrl = vpn.extractSubUrl(line);
    if (subUrl) {
      const r = await vpn.fetchSubscription(subUrl, settings.hwid);
      all = all.concat(r.servers);
      notes.push(r.servers.length ? ('подписка: ' + r.servers.length) : ('подписка пуста (' + r.diag + ')'));
    } else {
      const s = vpn.fromLink(line);
      if (s) all.push(s);
    }
  }
  all = vpn.dedupe(all);
  if (all.length) vpn.saveServers(serversFile, all);
  setVpn({ busy: false, servers: all.length || vpn.loadServers(serversFile).length,
    message: all.length ? ('Серверов загружено: ' + all.length) : ('Серверы не найдены. ' + notes.join('; ')) });
  return vpnState;
}

// ---------- окно ----------
function isDark() {
  return settings.theme === 'system' ? nativeTheme.shouldUseDarkColors : settings.theme !== 'light';
}
function barColor() {
  return settings.theme === 'amoled' ? '#000000' : (isDark() ? '#0e0e14' : '#f6f5fb');
}
function applyOverlayTheme() {
  if (!win || win.isDestroyed()) return;
  win.setBackgroundColor(barColor());
  try {
    win.setTitleBarOverlay({ color: barColor(), symbolColor: isDark() ? '#e6e3f5' : '#15141c', height: TAB_H });
  } catch (e) { /* ignore */ }
}

function createWindow() {
  win = new BrowserWindow({
    width: 1280, height: 800, minWidth: 720, minHeight: 480,
    title: 'Orbis',
    icon: path.join(__dirname, 'icon.ico'),
    backgroundColor: barColor(),
    titleBarStyle: 'hidden',
    titleBarOverlay: { color: barColor(), symbolColor: isDark() ? '#e6e3f5' : '#15141c', height: TAB_H },
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.setMenuBarVisibility(false);
  win.webContents.on('preload-error', (e, p, err) => {
    dialog.showErrorBox('Orbis: не загрузился preload', String((err && err.stack) || err));
  });
  win.webContents.on('render-process-gone', (e, d) => {
    dialog.showErrorBox('Orbis: интерфейс остановился', JSON.stringify(d));
  });
  win.loadFile(path.join(__dirname, 'ui.html'));
  win.on('resize', layout);
  win.on('enter-full-screen', layout);
  win.on('leave-full-screen', layout);
  win.on('closed', () => { win = null; });
}

function buildMenu() {
  const reload = () => nav('reload');
  const zoomBy = (d) => {
    const t = active();
    if (t && t.view) { const wc = t.view.webContents; wc.setZoomLevel(d === 0 ? 0 : wc.getZoomLevel() + d); }
  };
  const cycle = (d) => {
    if (!tabs.length) return;
    const i = tabs.findIndex((t) => t.id === activeId);
    switchTab(tabs[(i + d + tabs.length) % tabs.length].id);
  };
  const template = [{
    label: 'Orbis',
    submenu: [
      { label: 'Новая вкладка', accelerator: 'CmdOrCtrl+T', click: () => newTab() },
      { label: 'Новая приватная вкладка', accelerator: 'CmdOrCtrl+Shift+N', click: () => newTab(null, true) },
      { label: 'Настройки', accelerator: 'CmdOrCtrl+,', click: () => { if (win) win.webContents.send('open-settings'); } },
      { label: 'Закрыть вкладку', accelerator: 'CmdOrCtrl+W', click: () => { if (activeId) closeTab(activeId); } },
      { label: 'Адресная строка', accelerator: 'CmdOrCtrl+L', click: () => { if (win) win.webContents.send('focus-address'); } },
      { label: 'Адресная строка (F6)', accelerator: 'F6', visible: false, click: () => { if (win) win.webContents.send('focus-address'); } },
      { label: 'Обновить', accelerator: 'CmdOrCtrl+R', click: reload },
      { label: 'Обновить (F5)', accelerator: 'F5', visible: false, click: reload },
      { label: 'Назад', accelerator: 'Alt+Left', click: () => nav('back') },
      { label: 'Вперёд', accelerator: 'Alt+Right', click: () => nav('forward') },
      { label: 'Следующая вкладка', accelerator: 'Ctrl+Tab', click: () => cycle(1) },
      { label: 'Предыдущая вкладка', accelerator: 'Ctrl+Shift+Tab', click: () => cycle(-1) },
      { label: 'Увеличить', accelerator: 'CmdOrCtrl+=', click: () => zoomBy(0.5) },
      { label: 'Увеличить (+)', accelerator: 'CmdOrCtrl+Plus', visible: false, click: () => zoomBy(0.5) },
      { label: 'Уменьшить', accelerator: 'CmdOrCtrl+-', click: () => zoomBy(-0.5) },
      { label: 'Сбросить масштаб', accelerator: 'CmdOrCtrl+0', click: () => zoomBy(0) },
      { label: 'Инструменты разработчика', accelerator: 'F12', click: () => { const t = active(); if (t && t.view) t.view.webContents.openDevTools({ mode: 'detach' }); } },
    ],
  }];
  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

// ---------- связь с интерфейсом ----------
ipcMain.on('ui:ready', () => {
  sync();
  if (win) { win.webContents.send('settings', settings); pushVpn(); }
});
ipcMain.handle('settings:get', () => settings);
ipcMain.handle('settings:set', (e, patch) => {
  settings = { ...settings, ...patch };
  if (patch.privacy) rebuildKw();
  saveSettings();
  applyOverlayTheme();
  return settings;
});
ipcMain.on('tab:new', (e, arg) => newTab(arg && arg.url, arg && arg.incognito));
ipcMain.on('tab:close', (e, id) => closeTab(id));
ipcMain.on('tab:switch', (e, id) => switchTab(id));
ipcMain.on('tab:go', (e, { id, input }) => {
  const t = tabs.find((x) => x.id === id);
  if (t) navigate(t, input);
});
ipcMain.on('nav', (e, kind) => nav(kind));
ipcMain.on('zoom', (e, kind) => {
  const t = active();
  if (!t || !t.view) return;
  const wc = t.view.webContents;
  wc.setZoomLevel(kind === 'in' ? wc.getZoomLevel() + 0.5 : kind === 'out' ? wc.getZoomLevel() - 0.5 : 0);
});
ipcMain.on('devtools', () => {
  const t = active();
  if (t && t.view) t.view.webContents.openDevTools({ mode: 'detach' });
});
ipcMain.on('overlay', async (e, v) => {
  const on = !!v;
  if (on && !overlay) {
    // Снимок страницы, чтобы под меню/панелью не было пустоты, пока страница спрятана.
    const t = active();
    if (t && t.view && !t.home && win) {
      try {
        const img = await t.view.webContents.capturePage();
        win.webContents.send('snapshot', img.toDataURL());
      } catch (err) { /* ignore */ }
    }
  }
  overlay = on;
  layout();
  if (!on && win) win.webContents.send('snapshot', '');
});
ipcMain.handle('history:get', () => history.slice(-1000).reverse());
ipcMain.handle('history:clear', async () => {
  history = [];
  saveHistoryNow();
  try { await session.fromPartition(PARTITION).clearCache(); } catch (e) { /* ignore */ }
  return true;
});
ipcMain.handle('vpn:servers', () => vpn.loadServers(serversFile).map((x) => x.name));
ipcMain.handle('vpn:refresh', async () => {
  const r = await vpnRefresh();
  if (settings.vpn.enabled) await vpnStart();
  return r;
});
ipcMain.handle('vpn:apply', async () => {
  if (settings.vpn.enabled) await vpnStart();
  return vpnState;
});
ipcMain.handle('vpn:toggle', async (e, on) => {
  settings.vpn = { ...settings.vpn, enabled: !!on };
  saveSettings();
  if (on) await vpnStart(); else await vpnStop();
  return vpnState;
});

// ---------- запуск ----------
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', (e, argv) => {
    if (win) {
      if (win.isMinimized()) win.restore();
      win.focus();
      const u = argv.find((a) => /^https?:\/\//i.test(a));
      if (u) newTab(u);
    }
  });
  app.on('before-quit', () => { saveHistoryNow(); vpnKill(); });
  app.whenReady().then(async () => {
    const dir = app.getPath('userData');
    settingsFile = path.join(dir, 'settings.json');
    historyFile = path.join(dir, 'history.json');
    serversFile = path.join(dir, 'servers.json');
    loadSettings();
    loadHistory();
    for (const part of [PARTITION, INCOG]) {
      const ses = session.fromPartition(part);
      ses.setUserAgent(CHROME_UA, 'ru-RU,ru,en-US,en');
      installHeaderRewrite(ses);
    }
    createWindow();
    buildMenu();
    nativeTheme.on('updated', applyOverlayTheme);
    const u = process.argv.find((a) => /^https?:\/\//i.test(a));
    newTab(u);
    setVpn({ servers: vpn.loadServers(serversFile).length });
    if (settings.vpn.enabled) vpnStart();
  });
  app.on('window-all-closed', () => app.quit());
}
