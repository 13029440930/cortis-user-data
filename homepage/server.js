const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
// 管理员账号只从服务器环境变量读取，绝不写进代码/仓库：
//   ADMIN_EMAIL    管理员登录邮箱（大王的谷歌邮箱）
//   ADMIN_PASSWORD 管理员登录密码（已在 Altare 设置）
//   GITHUB_TOKEN   把注册用户存到 GitHub homepage/users.json
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const GH = 'https://api.github.com/repos/13029440930/cortis-user-data/contents/homepage/';
const LOCAL_USERS = path.join(__dirname, 'users.local.json');
const LOCAL_ABOUT = path.join(__dirname, 'about.local.json');
const LOCAL_HIDDEN = path.join(__dirname, 'hidden-messages.local.json');
const ABOUT_DEFAULT = { name: '暂未公开', intro: '暂未公开', role: '暂未公开', email: '暂未公开', phone: '暂未公开', other: '暂未公开', adminAvatar: '', adminName: '大王', adminTokenVersion: 0 };

// ---- 数据私有化：users/about/hidden-messages 以 AES-256-GCM 加密后存公开仓库 ----
// 主秘密优先 DATA_SECRET（可选，轮换 GITHUB_TOKEN 前先把旧 token 设为 DATA_SECRET 即可平滑迁移），
// 其次 GITHUB_TOKEN，再次 ADMIN_PASSWORD；本地无任何秘密时用固定开发派生（仅本地测试，数据无保密性）。
// 注意：主秘密变更（换 token 且未设 DATA_SECRET）后旧密文解不开、旧令牌失效，轮换前务必先备份/迁移。
const MASTER_SECRET = process.env.DATA_SECRET || process.env.GITHUB_TOKEN || ADMIN_PASSWORD || 'yunzhan-local-dev-only';
if (!process.env.DATA_SECRET && !process.env.GITHUB_TOKEN && !ADMIN_PASSWORD) {
  console.warn('[warn] no DATA_SECRET/GITHUB_TOKEN/ADMIN_PASSWORD set: using local-dev key derivation (local testing only)');
}
function deriveKey(label) {
  return crypto.createHmac('sha256', MASTER_SECRET).update('yunzhan:' + label + ':v1').digest();
}
const ENC_KEY = deriveKey('data-encryption'); // 与签名密钥域分离
const SIGN_KEY = deriveKey('session-signing');
function isEncrypted(v) {
  return !!(v && typeof v === 'object' && !Array.isArray(v) && v.enc === 1 && v.iv && v.tag && v.data);
}
function encryptData(name, data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  cipher.setAAD(Buffer.from(name)); // 绑定文件名，防密文在文件间调包
  const ct = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  return { enc: 1, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: ct.toString('base64') };
}
// 读取兼容旧明文（迁移期）；解密失败直接抛错，绝不回退为空数据以免覆盖丢数据。
function decryptData(name, stored) {
  if (!isEncrypted(stored)) return stored;
  const decipher = crypto.createDecipheriv('aes-256-gcm', ENC_KEY, Buffer.from(stored.iv, 'base64'));
  decipher.setAAD(Buffer.from(name));
  decipher.setAuthTag(Buffer.from(stored.tag, 'base64'));
  const pt = Buffer.concat([decipher.update(Buffer.from(stored.data, 'base64')), decipher.final()]);
  return JSON.parse(pt.toString('utf8'));
}

async function ghFile(name) {
  const r = await fetch(GH + name, {
    headers: { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN, Accept: 'application/vnd.github+json', 'User-Agent': 'site' },
    signal: AbortSignal.timeout(8000),
  });
  if (r.status === 404) return { data: null, sha: null };
  if (!r.ok) throw new Error('gh' + r.status);
  const j = await r.json();
  const stored = JSON.parse(Buffer.from(j.content, 'base64').toString());
  return { data: decryptData(name, stored), sha: j.sha, encrypted: isEncrypted(stored) };
}
async function ghPut(name, data, sha) {
  const r = await fetch(GH + name, {
    method: 'PUT',
    headers: { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN, Accept: 'application/vnd.github+json', 'User-Agent': 'site' },
    body: JSON.stringify({ message: 'update ' + name, content: Buffer.from(JSON.stringify(encryptData(name, data), null, 2)).toString('base64'), sha: sha || undefined }),
    signal: AbortSignal.timeout(8000),
  });
  if (!r.ok) throw new Error('gh' + r.status);
}

// 本地文件（仅本地测试）与 GitHub 走同一加密层；逻辑文件名作 AAD，本地/线上密文可互迁。
function loadLocal(name, file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); }
  catch (e) { if (e.code === 'ENOENT') return { data: null, sha: null, encrypted: false }; throw e; }
  const stored = JSON.parse(raw);
  return { data: decryptData(name, stored), sha: null, encrypted: isEncrypted(stored) };
}
function saveLocal(name, file, data) {
  fs.writeFileSync(file, JSON.stringify(encryptData(name, data), null, 2));
}

// 用户存储：有 GITHUB_TOKEN 时存 GitHub（线上持久化，加密）；没有时存本地文件（仅本地测试）
async function loadUsers() {
  if (process.env.GITHUB_TOKEN) {
    const f = await ghFile('users.json');
    return { users: f.data || {}, sha: f.sha, encrypted: f.encrypted };
  }
  const f = loadLocal('users.json', LOCAL_USERS);
  return { users: f.data || {}, sha: null, encrypted: f.encrypted };
}
async function saveUsers(users, sha) {
  if (process.env.GITHUB_TOKEN) return ghPut('users.json', users, sha);
  saveLocal('users.json', LOCAL_USERS, users);
}

async function loadAbout() {
  if (process.env.GITHUB_TOKEN) {
    const f = await ghFile('about.json');
    return { about: { ...ABOUT_DEFAULT, ...(f.data || {}) }, sha: f.sha, encrypted: f.encrypted };
  }
  const f = loadLocal('about.json', LOCAL_ABOUT);
  return { about: { ...ABOUT_DEFAULT, ...(f.data || {}) }, sha: null, encrypted: f.encrypted };
}
async function saveAbout(about, sha) {
  if (process.env.GITHUB_TOKEN) return ghPut('about.json', about, sha);
  saveLocal('about.json', LOCAL_ABOUT, about);
}

// 管理员头像/昵称存 about.json 的 adminAvatar/adminName 字段（管理员无 users.json 记录）；
// 内存缓存避免 3 秒心跳 /api/me 每次都读 GitHub，上传/删除/改名时更新缓存。
let adminProfileCache = null; // null=未加载
async function getAdminProfile() {
  if (adminProfileCache !== null) return adminProfileCache;
  try {
    const { about } = await loadAbout();
    adminProfileCache = { avatar: about.adminAvatar || '', name: String(about.adminName || '').trim().slice(0, 24) || ABOUT_DEFAULT.adminName, tokenVersion: about.adminTokenVersion || 0 };
  } catch (e) { return { avatar: '', name: ABOUT_DEFAULT.adminName, tokenVersion: 0 }; }
  return adminProfileCache;
}
async function getAdminAvatar() { return (await getAdminProfile()).avatar; }
async function getAdminName() { return (await getAdminProfile()).name; }
// 头像校验：只接受 jpeg/png/webp 的 data URL，校验 base64 结构与文件魔数，上限 200KB；不接受 SVG/任意 URL
const AVATAR_MAX = 200 * 1024;
function parseAvatar(dataUrl) {
  const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/.exec(String(dataUrl || ''));
  if (!m) return { error: '只支持 JPG/PNG/WebP 图片' };
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length) return { error: '图片数据无效' };
  if (buf.length > AVATAR_MAX) return { error: '头像图片不能超过 200KB' };
  if (buf.toString('base64').replace(/=+$/, '') !== m[2].replace(/=+$/, '')) return { error: '图片数据无效' };
  const magicOk =
    (m[1] === 'jpeg' && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) ||
    (m[1] === 'png' && buf.length > 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 && buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a) ||
    (m[1] === 'webp' && buf.length > 12 && buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP');
  if (!magicOk) return { error: '图片格式与内容不符' };
  return { dataUrl: 'data:image/' + m[1] + ';base64,' + buf.toString('base64') };
}

// 隐藏纪念页留言：有 GITHUB_TOKEN 时存 GitHub homepage/hidden-messages.json；没有时存本地文件（仅本地测试）
async function loadHiddenMessages() {
  if (process.env.GITHUB_TOKEN) {
    const f = await ghFile('hidden-messages.json');
    return { messages: Array.isArray(f.data) ? f.data : [], sha: f.sha, encrypted: f.encrypted };
  }
  const f = loadLocal('hidden-messages.json', LOCAL_HIDDEN);
  return { messages: Array.isArray(f.data) ? f.data : [], sha: null, encrypted: f.encrypted };
}
async function saveHiddenMessages(messages, sha) {
  if (process.env.GITHUB_TOKEN) return ghPut('hidden-messages.json', messages, sha);
  saveLocal('hidden-messages.json', LOCAL_HIDDEN, messages);
}

// 隐藏页权限：管理员（大王本人）默认可进；普通用户默认无权限，由管理员在后台开启
// （users.json 中 canAccessHiddenPage 字段），服务端每次校验，不只靠前端拦截。
async function canAccessHidden(session) {
  if (!session) return false;
  if (session.role === 'admin') return true;
  const { users } = await loadUsers();
  const usr = users[session.account];
  return !!(usr && !usr.banned && usr.canAccessHiddenPage === true);
}

// 隐藏页内容（2026-12-17 大王确认：fanshui 静态界面模拟代替原情侣纪念页展示；
// 原纪念页代码与 /api/hidden/messages 留言接口保留，切回时改前端渲染即可）。
// fanshui.html 约 3.3M 不塞进 index.html：存仓库 homepage/fanshui.html，
// 本路由校验登录+隐藏页权限后经 GitHub API 拉取（避开 raw 缓存延迟）并内存缓存 30 分钟；
// 本地测试时优先读同目录 fanshui.html。注意仓库为公开仓库，此门控为站内访问控制。
let fanshuiCache = null; // {at, html}
async function loadFanshuiPage() {
  const local = path.join(__dirname, 'fanshui.html');
  if (fs.existsSync(local)) return fs.readFileSync(local, 'utf8');
  if (fanshuiCache && Date.now() - fanshuiCache.at < 1800000) return fanshuiCache.html;
  const r = await fetch(GH + 'fanshui.html', {
    headers: { Authorization: 'Bearer ' + process.env.GITHUB_TOKEN, Accept: 'application/vnd.github.raw+json', 'User-Agent': 'site' },
    signal: AbortSignal.timeout(20000),
  });
  if (!r.ok) throw new Error('gh' + r.status);
  const html = await r.text();
  fanshuiCache = { at: Date.now(), html };
  return html;
}

function hashPass(pass) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(pass, salt, 64).toString('hex');
  return 'scrypt:' + salt + ':' + hash;
}
function verifyPass(pass, stored) {
  if (!stored) return false;
  if (stored.startsWith('scrypt:')) {
    const [, salt, hash] = stored.split(':');
    const calc = crypto.scryptSync(pass, salt, 64);
    const orig = Buffer.from(hash, 'hex');
    return calc.length === orig.length && crypto.timingSafeEqual(calc, orig);
  }
  // 兼容旧版 sha256 记录
  return crypto.createHash('sha256').update(pass).digest('hex') === stored;
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}

// 无状态签名令牌（HMAC-SHA256）：服务器重启不掉线。载荷含 account/role/name/exp/remember/nonce/tv。
// 失效机制：用户记录 tokenVersion（改密/找回重置/管理员重置/封禁时递增，验签时比对 users.json）；
// 管理员用 about.json 的 adminTokenVersion，并绑定 ADMIN_PASSWORD 指纹，改管理员密码旧令牌即失效。
// 退出登录把 nonce 放进内存黑名单（重启后黑名单清空，被复制的旧令牌在过期前可能复活，属已知取舍）。
// 旧版内存令牌与本格式不兼容，发布后所有人需重新登录一次。
const REMEMBER_MS = 30 * 24 * 3600 * 1000;
const SESSION_MS = 12 * 3600 * 1000;
const revokedNonces = new Map(); // nonce -> exp
function adminPassFingerprint() {
  return crypto.createHmac('sha256', SIGN_KEY).update('admin-pass:' + ADMIN_PASSWORD).digest('hex').slice(0, 16);
}
function newSession(account, name, role, remember, tokenVersion) {
  const exp = Date.now() + (remember ? REMEMBER_MS : SESSION_MS);
  const payload = { account, name, role, exp, remember: !!remember, nonce: crypto.randomBytes(12).toString('hex'), tv: tokenVersion || 0 };
  if (role === 'admin') payload.pv = adminPassFingerprint();
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SIGN_KEY).update(body).digest('base64url');
  return { token: 'v1.' + body + '.' + sig, expiresAt: new Date(exp).toISOString(), remember: !!remember };
}
// 保密答案归一化后 scrypt 哈希存储，明文不落盘
function normAnswer(a) { return String(a || '').trim().toLowerCase().replace(/\s+/g, ' '); }
function hashAnswer(a) { return hashPass(normAnswer(a)); }
function verifyAnswer(a, stored) { return !!stored && verifyPass(normAnswer(a), stored); }
function parseSecurity(b) {
  let q = String(b.question || '').trim().slice(0, 50);
  if (q === '__custom__') q = String(b.questionCustom || '').trim().slice(0, 50);
  const a = normAnswer(b.answer);
  if (!q && !a) return { question: '', answerHash: null };
  if (!q || !a) return null;
  if (a.length > 50) return null;
  return { question: q, answerHash: hashAnswer(a) };
}
// 找回密码限速：同账号+IP 15 分钟内答错 5 次锁定；另有 IP 全局上限防扫号
const forgotFails = new Map();
function forgotKey(account, ip) { return account + '|' + ip; }
function forgotLocked(account, ip) {
  const now = Date.now();
  const f = forgotFails.get(forgotKey(account, ip));
  const g = forgotFails.get('ip|' + ip);
  return (f && now - f.at < 900000 && f.n >= 5) || (g && now - g.at < 900000 && g.n >= 20);
}
function recordForgotFail(account, ip) {
  for (const k of [forgotKey(account, ip), 'ip|' + ip]) {
    const f = forgotFails.get(k);
    if (!f || Date.now() - f.at >= 900000) forgotFails.set(k, { n: 1, at: Date.now() });
    else f.n++;
  }
}
// 保密答案验证通过后发一次性重置令牌（10 分钟，内存存储，单次使用）
const resetTokens = new Map();
async function mustChangeGuard(session) {
  if (!session || session.role === 'admin') return false;
  const { users } = await loadUsers();
  const usr = users[session.account];
  return !!(usr && usr.mustChangePassword);
}
async function getSession(req) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'v1') return null;
  const sig = crypto.createHmac('sha256', SIGN_KEY).update(parts[1]).digest();
  const given = Buffer.from(parts[2], 'base64url');
  if (given.length !== sig.length || !crypto.timingSafeEqual(given, sig)) return null;
  let p;
  try { p = JSON.parse(Buffer.from(parts[1], 'base64url').toString()); } catch (e) { return null; }
  if (!p || !p.account || !p.exp || Date.now() > p.exp) return null;
  if (revokedNonces.has(p.nonce)) return null;
  const base = { token, account: p.account, name: p.name || '', role: p.role || 'user', exp: p.exp, remember: !!p.remember, nonce: p.nonce };
  if (base.role === 'admin') {
    if (!ADMIN_EMAIL || base.account !== ADMIN_EMAIL) return null;
    if (p.pv !== adminPassFingerprint()) return null;
    const profile = await getAdminProfile();
    if ((p.tv || 0) !== (profile.tokenVersion || 0)) return null;
    return { ...base, name: profile.name };
  }
  const { users } = await loadUsers();
  const usr = users[base.account];
  if (!usr) return null;
  // 封禁优先返回 banned 会话：3 秒心跳 /api/me 据此弹全屏封禁遮罩；其余接口均校验 banned 拿不到数据。
  if (usr.banned) return { ...base, name: usr.nick || base.name, banned: true, banReason: usr.banReason || '' };
  if ((p.tv || 0) !== (usr.tokenVersion || 0)) return null;
  return { ...base, name: usr.nick || base.name };
}

function readBody(req, limit) {
  limit = limit || 65536;
  return new Promise((resolve) => {
    let d = '', tooLarge = false;
    req.on('data', (c) => { if (tooLarge) return; d += c; if (d.length > limit) { tooLarge = true; d = ''; } });
    req.on('end', () => { if (tooLarge) return resolve({ __tooLarge: true }); try { resolve(JSON.parse(d || '{}')); } catch (e) { resolve({}); } });
    req.on('error', () => resolve({}));
  });
}
function send(res, obj, code = 200) {
  res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}

// 登录限速：同一 IP 10 分钟内失败 10 次后暂停
const fails = new Map();
function tooManyFails(ip) {
  const f = fails.get(ip);
  return f && Date.now() - f.at < 600000 && f.n >= 10;
}
function recordFail(ip) {
  const f = fails.get(ip);
  if (!f || Date.now() - f.at >= 600000) fails.set(ip, { n: 1, at: Date.now() });
  else f.n++;
}

// 登录/注册日志：仅保存在服务器内存，重启后清空（管理后台展示真实记录，不编造历史）
const authLogs = [];
function parseUA(ua) {
  ua = String(ua || '');
  let browser = '未知', os = '未知', device = 'Desktop';
  if (/Edg\//.test(ua)) browser = 'Edge';
  else if (/Chrome\//.test(ua)) browser = 'Chrome';
  else if (/Firefox\//.test(ua)) browser = 'Firefox';
  else if (/Safari\//.test(ua)) browser = 'Safari';
  if (/Windows/.test(ua)) os = 'Windows';
  else if (/iPhone|iPad/.test(ua)) { os = 'iOS'; device = /iPad/.test(ua) ? 'iPad' : 'iPhone'; }
  else if (/Android/.test(ua)) { os = 'Android'; device = 'Android'; }
  else if (/Mac OS/.test(ua)) os = 'macOS';
  else if (/Linux/.test(ua)) os = 'Linux';
  return { browser, os, device };
}
function logAuth(req, ip, account, type) {
  const ua = parseUA(req.headers['user-agent']);
  authLogs.unshift({ time: new Date().toISOString(), account, type, ip: ip || '', ...ua });
  if (authLogs.length > 200) authLogs.length = 200;
}

const wCache = {};
async function weather(ip) {
  const key = ip || 'default';
  if (wCache[key] && Date.now() - wCache[key].at < 1800000) return wCache[key].v;
  let city = '大连', lat = 38.91, lon = 121.61;
  try {
    const q = ip && !/^(127\.|::1|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip) ? ip : '';
    const r = await fetch('http://ip-api.com/json/' + q + '?lang=zh-CN', { signal: AbortSignal.timeout(5000) });
    const j = await r.json();
    if (j && j.lat) { city = j.city || city; lat = j.lat; lon = j.lon; }
  } catch (e) {}
  let v = { city, temp: '--', desc: '天气加载中', low: null, high: null };
  try {
    const r = await fetch(`https://api.open-meteo.com/v1/forecast?latitude=${lat}&longitude=${lon}&current=temperature_2m,weather_code&daily=temperature_2m_max,temperature_2m_min&timezone=auto`, { signal: AbortSignal.timeout(5000) });
    const j = await r.json();
    const codes = { 0: '晴', 1: '晴间多云', 2: '多云', 3: '阴', 45: '雾', 48: '雾', 51: '小雨', 53: '小雨', 55: '小雨', 61: '雨', 63: '雨', 65: '大雨', 71: '雪', 73: '雪', 75: '大雪', 80: '阵雨', 81: '阵雨', 82: '暴雨', 95: '雷雨' };
    v = {
      city,
      temp: Math.round(j.current.temperature_2m),
      desc: codes[j.current.weather_code] || '多云',
      low: j.daily ? Math.round(j.daily.temperature_2m_min[0]) : null,
      high: j.daily ? Math.round(j.daily.temperature_2m_max[0]) : null,
    };
  } catch (e) {}
  wCache[key] = { at: Date.now(), v };
  return v;
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || req.socket.remoteAddress || '';
  try {
    if (u.pathname === '/api/weather') return send(res, await weather(ip));

    if (u.pathname === '/api/me') {
      const s = await getSession(req);
      if (!s) return send(res, { guest: true });
      if (s.banned) return send(res, { guest: true, banned: true, banReason: s.banReason || '' });
      let createdAt = null;
      let canAccessHiddenPage = s.role === 'admin';
      let mustChangePassword = false, hasSecurityQuestion = false, securityQuestion = '';
      let avatar = null;
      let name = s.name;
      if (s.role === 'admin') {
        const adminProfile = await getAdminProfile();
        avatar = adminProfile.avatar || null;
        name = adminProfile.name;
      }
      if (s.role !== 'admin') {
        const { users } = await loadUsers();
        const usr = users[s.account];
        if (!usr) return send(res, { guest: true });
        if (usr.banned) return send(res, { guest: true, banned: true, banReason: usr.banReason || '' });
        createdAt = usr.createdAt || null;
        canAccessHiddenPage = usr.canAccessHiddenPage === true;
        mustChangePassword = !!usr.mustChangePassword;
        hasSecurityQuestion = !!usr.securityAnswerHash;
        securityQuestion = usr.securityQuestion || '';
        avatar = usr.avatar || null;
      }
      const me = { account: s.account, name, role: s.role, createdAt, canAccessHiddenPage, mustChangePassword, hasSecurityQuestion, securityQuestion, avatar };
      if (u.searchParams.get('light')) delete me.avatar; // 3 秒心跳用，避免反复传头像数据
      return send(res, me);
    }

    // 头像上传/删除：POST {avatar: dataUrl} 保存，POST {avatar: null} 或 DELETE 删除恢复默认
    if (u.pathname === '/api/avatar' && (req.method === 'POST' || req.method === 'DELETE')) {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (s.banned) return send(res, { error: '账号已被禁用', banned: true, banReason: s.banReason || '' }, 403);
      const b = req.method === 'DELETE' ? { avatar: null } : await readBody(req, 400000);
      if (b.__tooLarge) return send(res, { error: '头像图片不能超过 200KB' }, 413);
      let avatar = null;
      if (b.avatar !== null && b.avatar !== undefined && b.avatar !== '') {
        const parsed = parseAvatar(b.avatar);
        if (parsed.error) return send(res, { error: parsed.error }, 400);
        avatar = parsed.dataUrl;
      }
      if (s.role === 'admin') {
        const { about, sha } = await loadAbout();
        about.adminAvatar = avatar || '';
        await saveAbout(about, sha);
        adminProfileCache = { avatar: about.adminAvatar, name: String(about.adminName || '').trim().slice(0, 24) || ABOUT_DEFAULT.adminName, tokenVersion: about.adminTokenVersion || 0 };
        return send(res, { ok: true, avatar });
      }
      const { users, sha } = await loadUsers();
      const usr = users[s.account];
      if (!usr) return send(res, { error: '账号不存在' }, 404);
      if (usr.banned) return send(res, { error: '账号已被禁用', banned: true, banReason: usr.banReason || '' }, 403);
      if (usr.mustChangePassword) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      if (avatar) usr.avatar = avatar; else delete usr.avatar;
      await saveUsers(users, sha);
      return send(res, { ok: true, avatar });
    }

    if (u.pathname === '/api/profile' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      const b = await readBody(req);
      const rawNick = String(b.nick || b.nickname || '').trim();
      if (!rawNick) return send(res, { error: '昵称不能为空' }, 400);
      if (s.role === 'admin') {
        if (rawNick.length > 24) return send(res, { error: '昵称不能超过 24 个字符' }, 400);
        const { about, sha } = await loadAbout();
        about.adminName = rawNick;
        await saveAbout(about, sha);
        adminProfileCache = { avatar: about.adminAvatar || '', name: rawNick, tokenVersion: about.adminTokenVersion || 0 };
        return send(res, { ok: true, account: s.account, name: rawNick, role: s.role });
      }
      const nick = rawNick.slice(0, 24);
      const { users, sha } = await loadUsers();
      if (!users[s.account]) return send(res, { error: '账号不存在' }, 404);
      if (users[s.account].banned) return send(res, { error: '账号已被禁用', banned: true, banReason: users[s.account].banReason || '' }, 403);
      if (users[s.account].mustChangePassword) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      users[s.account].nick = nick;
      await saveUsers(users, sha);
      return send(res, { ok: true, account: s.account, name: nick, role: s.role });
    }

    if (u.pathname === '/api/password' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (s.role === 'admin') return send(res, { error: '管理员密码不在此修改，请在 Altare 环境变量 ADMIN_PASSWORD 中修改' }, 400);
      if (tooManyFails(ip)) return send(res, { error: '尝试次数太多，10 分钟后再试' }, 429);
      const b = await readBody(req);
      const oldPass = String(b.oldPass || b.oldPassword || '');
      const newPass = String(b.newPass || b.newPassword || '');
      const newPass2 = b.newPass2 !== undefined ? String(b.newPass2) : (b.newPassword2 !== undefined ? String(b.newPassword2) : undefined);
      if (newPass.length < 6) return send(res, { error: '新密码至少 6 位' }, 400);
      if (newPass2 !== undefined && newPass2 !== newPass) return send(res, { error: '两次新密码不一致' }, 400);
      if (newPass === oldPass) return send(res, { error: '新密码不能与旧密码相同' }, 400);
      const { users, sha } = await loadUsers();
      const usr = users[s.account];
      if (!usr) return send(res, { error: '账号不存在' }, 404);
      if (!verifyPass(oldPass, usr.pass)) { recordFail(ip); return send(res, { error: '旧密码不对' }, 401); }
      if (usr.banned) return send(res, { error: '账号已被禁用', banned: true, banReason: usr.banReason || '' }, 403);
      usr.pass = hashPass(newPass);
      usr.mustChangePassword = false;
      usr.tokenVersion = (usr.tokenVersion || 0) + 1; // 旧令牌全部失效
      await saveUsers(users, sha);
      fails.delete(ip);
      // 给当前设备发新令牌保持登录，其他设备旧令牌随 tokenVersion 递增失效
      const sess = newSession(s.account, usr.nick || s.name, usr.role || 'user', s.remember, usr.tokenVersion);
      return send(res, { ok: true, ...sess });
    }

    if (u.pathname === '/api/security-question' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (s.role === 'admin') return send(res, { error: '管理员账号不设置保密问题，密码在 Altare 环境变量 ADMIN_PASSWORD 中管理' }, 400);
      if (tooManyFails(ip)) return send(res, { error: '尝试次数太多，10 分钟后再试' }, 429);
      const b = await readBody(req);
      const sec = parseSecurity(b);
      if (!sec || !sec.question) return send(res, { error: '请填写保密问题和答案' }, 400);
      const { users, sha } = await loadUsers();
      const usr = users[s.account];
      if (!usr) return send(res, { error: '账号不存在' }, 404);
      if (usr.banned) return send(res, { error: '账号已被禁用', banned: true, banReason: usr.banReason || '' }, 403);
      if (usr.mustChangePassword) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      if (!verifyPass(String(b.pass || ''), usr.pass)) { recordFail(ip); return send(res, { error: '当前密码不对' }, 401); }
      usr.securityQuestion = sec.question;
      usr.securityAnswerHash = sec.answerHash;
      await saveUsers(users, sha);
      return send(res, { ok: true, hasSecurityQuestion: true, securityQuestion: sec.question });
    }

    // 找回密码第一步：取保密问题。账号不存在/未设置/管理员账号统一提示，不区分；
    // 能返回问题本身即表明该账号设置了保密问题，这是自助找回流程的固有取舍。
    if (u.pathname === '/api/forgot/question' && req.method === 'POST') {
      const b = await readBody(req);
      const account = String(b.account || '').trim().toLowerCase();
      if (forgotLocked(account, ip)) return send(res, { error: '尝试次数太多，15 分钟后再试' }, 429);
      const { users } = await loadUsers();
      const usr = users[account];
      if (!usr || !usr.securityAnswerHash || (ADMIN_EMAIL && account === ADMIN_EMAIL)) {
        recordForgotFail(account, ip);
        return send(res, { error: '该账号未设置保密问题或不存在，请联系管理员重置' }, 404);
      }
      return send(res, { account, question: usr.securityQuestion || '' });
    }

    if (u.pathname === '/api/forgot/verify' && req.method === 'POST') {
      const b = await readBody(req);
      const account = String(b.account || '').trim().toLowerCase();
      if (forgotLocked(account, ip)) return send(res, { error: '尝试次数太多，15 分钟后再试' }, 429);
      const { users } = await loadUsers();
      const usr = users[account];
      if (!usr || !verifyAnswer(b.answer, usr.securityAnswerHash)) {
        recordForgotFail(account, ip);
        return send(res, { error: '保密答案不对' }, 401);
      }
      forgotFails.delete(forgotKey(account, ip));
      const rt = crypto.randomBytes(24).toString('hex');
      resetTokens.set(rt, { account, exp: Date.now() + 600000 });
      return send(res, { ok: true, resetToken: rt });
    }

    if (u.pathname === '/api/forgot/reset' && req.method === 'POST') {
      const b = await readBody(req);
      const rec = resetTokens.get(String(b.resetToken || ''));
      if (!rec || Date.now() > rec.exp) { resetTokens.delete(String(b.resetToken || '')); return send(res, { error: '重置已过期，请重新验证保密问题' }, 401); }
      const newPass = String(b.newPass || '');
      if (newPass.length < 6) return send(res, { error: '新密码至少 6 位' }, 400);
      if (b.newPass2 !== undefined && String(b.newPass2) !== newPass) return send(res, { error: '两次新密码不一致' }, 400);
      const { users, sha } = await loadUsers();
      const usr = users[rec.account];
      if (!usr) return send(res, { error: '账号不存在' }, 404);
      usr.pass = hashPass(newPass);
      usr.mustChangePassword = false;
      usr.tokenVersion = (usr.tokenVersion || 0) + 1; // 重置后旧令牌全部失效
      await saveUsers(users, sha);
      resetTokens.delete(String(b.resetToken || ''));
      logAuth(req, ip, rec.account, '找回密码重置');
      return send(res, { ok: true });
    }

    if (u.pathname === '/api/about' && req.method === 'GET') {
      const { about } = await loadAbout();
      const { adminTokenVersion, ...pub } = about;
      return send(res, pub);
    }

    if (u.pathname === '/api/about' && (req.method === 'PUT' || req.method === 'POST')) {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      const b = await readBody(req);
      const { about: existing, sha } = await loadAbout();
      const about = {
        adminAvatar: existing.adminAvatar || '',
        adminName: String(existing.adminName || '').trim().slice(0, 24) || ABOUT_DEFAULT.adminName,
        adminTokenVersion: existing.adminTokenVersion || 0,
      }; // 头像/管理员昵称/令牌版本不走关于页编辑，避免被覆盖
      for (const k of Object.keys(ABOUT_DEFAULT)) {
        if (k === 'adminAvatar' || k === 'adminName' || k === 'adminTokenVersion') continue;
        const v = String(b[k] || '').trim().slice(0, k === 'intro' ? 500 : 120);
        about[k] = v || ABOUT_DEFAULT[k];
      }
      await saveAbout(about, sha);
      adminProfileCache = { avatar: about.adminAvatar, name: about.adminName, tokenVersion: about.adminTokenVersion };
      const { adminTokenVersion, ...pub } = about;
      return send(res, pub);
    }

    if (u.pathname === '/api/logout' && req.method === 'POST') {
      const s = await getSession(req);
      if (s && s.nonce) {
        revokedNonces.set(s.nonce, s.exp);
        const now = Date.now();
        for (const [nonce, exp] of revokedNonces) if (exp < now) revokedNonces.delete(nonce);
      }
      return send(res, { ok: true });
    }

    if (u.pathname === '/api/register' && req.method === 'POST') {
      const b = await readBody(req);
      const account = String(b.account || b.name || '').trim().toLowerCase();
      const nick = String(b.nick || '').trim().slice(0, 24) || account.split('@')[0];
      const pass = String(b.pass || '');
      if (account.length < 3 || account.length > 64) return send(res, { error: '账号至少 3 个字符' }, 400);
      if (pass.length < 6) return send(res, { error: '密码至少 6 位' }, 400);
      if (b.pass2 !== undefined && String(b.pass2) !== pass) return send(res, { error: '两次密码不一致' }, 400);
      if (ADMIN_EMAIL && account === ADMIN_EMAIL) return send(res, { error: '该账号不可注册' }, 400);
      const sec = parseSecurity(b);
      if (!sec) return send(res, { error: '保密问题和答案要么都填、要么都不填' }, 400);
      const { users, sha } = await loadUsers();
      if (users[account]) return send(res, { error: '账号已被注册，换一个或直接登录' }, 400);
      users[account] = { nick, pass: hashPass(pass), role: 'user', banned: false, banReason: '', canAccessHiddenPage: false, mustChangePassword: false, securityQuestion: sec.question, securityAnswerHash: sec.answerHash, tokenVersion: 0, createdAt: new Date().toISOString() };
      await saveUsers(users, sha);
      const sess = newSession(account, nick, 'user', b.remember !== false, 0);
      logAuth(req, ip, account, '注册');
      return send(res, { ...sess, account, name: nick, role: 'user', avatar: null, canAccessHiddenPage: false, mustChangePassword: false, hasSecurityQuestion: !!sec.answerHash, securityQuestion: sec.question });
    }

    if (u.pathname === '/api/login' && req.method === 'POST') {
      if (tooManyFails(ip)) return send(res, { error: '尝试次数太多，10 分钟后再试' }, 429);
      const b = await readBody(req);
      const account = String(b.account || b.name || '').trim().toLowerCase();
      const pass = String(b.pass || '');
      // 管理员：谷歌邮箱 + 服务器环境变量里的管理员密码，与普通用户共用登录口
      if (ADMIN_EMAIL && ADMIN_PASSWORD && account === ADMIN_EMAIL && safeEqual(pass, ADMIN_PASSWORD)) {
        fails.delete(ip);
        const adminProfile = await getAdminProfile();
        const sess = newSession(account, adminProfile.name, 'admin', b.remember !== false, adminProfile.tokenVersion || 0);
        logAuth(req, ip, account, '管理员登录');
        return send(res, { ...sess, account, name: adminProfile.name, role: 'admin', avatar: adminProfile.avatar || null, canAccessHiddenPage: true, mustChangePassword: false, hasSecurityQuestion: false, securityQuestion: '' });
      }
      const { users } = await loadUsers();
      const usr = users[account];
      if (!usr || !verifyPass(pass, usr.pass)) {
        recordFail(ip);
        return send(res, { error: '账号或密码不对' }, 401);
      }
      if (usr.banned) return send(res, { error: '账号已被禁用，请联系管理员', banned: true, banReason: usr.banReason || '' }, 403);
      fails.delete(ip);
      const name = usr.nick || account.split('@')[0];
      const sess = newSession(account, name, usr.role || 'user', b.remember !== false, usr.tokenVersion || 0);
      logAuth(req, ip, account, '登录');
      return send(res, { ...sess, account, name, role: usr.role || 'user', avatar: usr.avatar || null, canAccessHiddenPage: usr.canAccessHiddenPage === true, mustChangePassword: !!usr.mustChangePassword, hasSecurityQuestion: !!usr.securityAnswerHash, securityQuestion: usr.securityQuestion || '' });
    }

    if (u.pathname === '/api/admin/users') {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      const { users } = await loadUsers();
      return send(res, Object.entries(users).map(([account, v]) => ({
        account, name: v.nick || account, role: v.role || 'user', banned: !!v.banned, banReason: v.banReason || '', mustChangePassword: !!v.mustChangePassword, hasSecurityQuestion: !!v.securityAnswerHash, canAccessHiddenPage: v.canAccessHiddenPage === true, createdAt: v.createdAt || null,
      })));
    }

    if (u.pathname === '/api/admin/logs') {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      return send(res, authLogs);
    }

    if (u.pathname === '/api/admin/ban' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      const b = await readBody(req);
      const account = String(b.account || b.name || '').trim().toLowerCase();
      const { users, sha } = await loadUsers();
      if (!users[account]) return send(res, { error: '用户不存在' }, 404);
      users[account].banned = b.banned !== undefined ? !!b.banned : !users[account].banned;
      users[account].banReason = users[account].banned ? String(b.reason || '').trim().slice(0, 200) : '';
      if (users[account].banned) users[account].tokenVersion = (users[account].tokenVersion || 0) + 1;
      await saveUsers(users, sha);
      // 封禁：tokenVersion 递增使旧令牌失效；验签时封禁优先返回 banned，3 秒心跳 /api/me 据此弹全屏遮罩；
      // 解封后旧令牌仍因版本不符失效，用户需重新登录。
      return send(res, { ok: true, account, banned: users[account].banned, banReason: users[account].banReason });
    }

    if (u.pathname === '/api/admin/reset-password' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      const b = await readBody(req);
      const account = String(b.account || '').trim().toLowerCase();
      if (ADMIN_EMAIL && account === ADMIN_EMAIL) return send(res, { error: '管理员密码在 Altare 环境变量 ADMIN_PASSWORD 中修改' }, 400);
      let tempPass = String(b.tempPass || '');
      if (tempPass && tempPass.length < 6) return send(res, { error: '临时密码至少 6 位' }, 400);
      if (tempPass && b.tempPass2 !== undefined && String(b.tempPass2) !== tempPass) return send(res, { error: '两次临时密码不一致' }, 400);
      const generated = !tempPass;
      if (generated) tempPass = crypto.randomBytes(6).toString('base64url').slice(0, 10);
      const { users, sha } = await loadUsers();
      if (!users[account]) return send(res, { error: '用户不存在' }, 404);
      users[account].pass = hashPass(tempPass);
      users[account].mustChangePassword = true;
      users[account].tokenVersion = (users[account].tokenVersion || 0) + 1; // 旧令牌全部失效
      await saveUsers(users, sha);
      logAuth(req, ip, account, '管理员重置密码');
      // 临时密码只在本次响应里展示给管理员一次，服务端不保存明文
      return send(res, { ok: true, account, tempPass, generated, mustChangePassword: true });
    }

    if (u.pathname === '/api/admin/hidden-permission' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s || s.role !== 'admin') return send(res, { error: '无权限' }, 403);
      const b = await readBody(req);
      const account = String(b.account || '').trim().toLowerCase();
      const { users, sha } = await loadUsers();
      if (!users[account]) return send(res, { error: '用户不存在' }, 404);
      users[account].canAccessHiddenPage = b.canAccessHiddenPage === true;
      await saveUsers(users, sha);
      return send(res, { ok: true, account, canAccessHiddenPage: users[account].canAccessHiddenPage });
    }

    if (u.pathname === '/api/hidden/page' && req.method === 'GET') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (s.banned) return send(res, { error: '账号已被禁用', banned: true, banReason: s.banReason || '' }, 403);
      if (await mustChangeGuard(s)) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      if (!(await canAccessHidden(s))) return send(res, { error: '你没有访问该专属页面的权限' }, 403);
      const html = await loadFanshuiPage();
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end(html);
    }

    if (u.pathname === '/api/hidden/messages' && req.method === 'GET') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (await mustChangeGuard(s)) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      if (!(await canAccessHidden(s))) return send(res, { error: '你没有访问该专属页面的权限' }, 403);
      const { messages } = await loadHiddenMessages();
      return send(res, messages.map((m) => ({ from: m.from, text: m.text, time: m.time })));
    }

    if (u.pathname === '/api/hidden/messages' && req.method === 'POST') {
      const s = await getSession(req);
      if (!s) return send(res, { error: '请先登录' }, 401);
      if (await mustChangeGuard(s)) return send(res, { error: '请先修改密码', mustChangePassword: true }, 403);
      if (!(await canAccessHidden(s))) return send(res, { error: '你没有访问该专属页面的权限' }, 403);
      const b = await readBody(req);
      const text = String(b.text || '').trim().slice(0, 300);
      if (!text) return send(res, { error: '请先写下悄悄话内容' }, 400);
      const from = String(b.from || '').trim().slice(0, 20) || s.name || '匿名';
      const { messages, sha } = await loadHiddenMessages();
      messages.unshift({ from, text, time: new Date().toISOString(), account: s.account });
      if (messages.length > 200) messages.length = 200;
      await saveHiddenMessages(messages, sha);
      return send(res, { ok: true, messages: messages.map((m) => ({ from: m.from, text: m.text, time: m.time })) });
    }

    if (u.pathname === '/api/contacts' && req.method === 'GET') {
      if (!process.env.GITHUB_TOKEN) return send(res, {});
      const f = await ghFile('contacts.json');
      return send(res, f.data || {});
    }

    if (u.pathname.startsWith('/api/')) return send(res, { error: '接口不存在' }, 404);

    const file = u.pathname.startsWith('/workbench') ? 'workbench.html' : 'index.html';
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
    res.end(fs.readFileSync(path.join(__dirname, file)));
  } catch (e) {
    send(res, { error: '服务器开小差了，稍后再试' }, 500);
  }
});
server.listen(PORT, () => console.log('listening on ' + PORT + (ADMIN_EMAIL ? ' (admin email configured)' : ' (ADMIN_EMAIL not set)')));
// 启动迁移：把旧明文数据文件加密回写到公开仓库；任一失败只记日志，下次写入时仍会自动加密。
(async () => {
  try {
    const u = await loadUsers();
    if (!u.encrypted && Object.keys(u.users).length) { await saveUsers(u.users, u.sha); console.log('[migrate] users.json encrypted'); }
    const a = await loadAbout();
    if (!a.encrypted && a.sha !== null || (!a.encrypted && !process.env.GITHUB_TOKEN && fs.existsSync(LOCAL_ABOUT))) {
      await saveAbout(a.about, a.sha); console.log('[migrate] about.json encrypted');
    }
    const h = await loadHiddenMessages();
    if (!h.encrypted && h.messages.length) { await saveHiddenMessages(h.messages, h.sha); console.log('[migrate] hidden-messages.json encrypted'); }
  } catch (e) { console.warn('[migrate] skipped:', e.message); }
})();
