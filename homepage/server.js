const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// 卡网商城系统：客户端商城 + 管理员后台。旧云站页面与功能已全部移除，不再读取/暴露旧数据。
// 管理员账号只从服务器环境变量读取，绝不写进代码/仓库：
//   ADMIN_EMAIL    管理员登录邮箱
//   ADMIN_PASSWORD 管理员登录密码
//   GITHUB_TOKEN   商品/订单/设置/分类加密存 GitHub homepage/shop-*.json（无 token 时存本地 *.local.json，仅本地测试）
//   DATA_SECRET    可选主秘密；轮换 GITHUB_TOKEN 前先把旧 token 设为 DATA_SECRET，否则旧密文解不开
const PORT = process.env.PORT || 3000;
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const GH = 'https://api.github.com/repos/13029440930/cortis-user-data/contents/homepage/';

// 主秘密只允许 DATA_SECRET（优先）或 GITHUB_TOKEN 派生，保持原派生算法不变以免旧密文解不开；
// 两者都没有时仅本地开发：生成临时随机秘密（重启后旧数据/令牌失效），绝不打印秘密本身。
const MASTER_SECRET = process.env.DATA_SECRET || process.env.GITHUB_TOKEN || crypto.randomBytes(32).toString('hex');
if (!process.env.DATA_SECRET && !process.env.GITHUB_TOKEN) {
  console.warn('[warn] no DATA_SECRET/GITHUB_TOKEN set: using ephemeral random secret (local testing only, data will not survive restart)');
}
function deriveKey(label) {
  return crypto.createHmac('sha256', MASTER_SECRET).update('yunzhan:' + label + ':v1').digest();
}
const ENC_KEY = deriveKey('data-encryption');
const SIGN_KEY = deriveKey('session-signing');
function isEncrypted(v) {
  return !!(v && typeof v === 'object' && !Array.isArray(v) && v.enc === 1 && v.iv && v.tag && v.data);
}
function encryptData(name, data) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', ENC_KEY, iv);
  cipher.setAAD(Buffer.from(name));
  const ct = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  return { enc: 1, iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), data: ct.toString('base64') };
}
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

// 管理员无状态签名令牌（HMAC-SHA256，重启不掉线）；绑定 ADMIN_PASSWORD 指纹，改密码旧令牌失效。
// 退出登录把 nonce 放进黑名单并加密持久化（shop-revoked.json），重启后仍失效；过期条目清理。
const REMEMBER_MS = 7 * 24 * 3600 * 1000;
const SESSION_MS = 12 * 3600 * 1000;
const revokedNonces = new Map();
const LOCAL_SHOP_REVOKED = path.join(__dirname, 'shop-revoked.local.json');
let revokedLoaded = null;
function ensureRevokedLoaded() {
  if (!revokedLoaded) {
    revokedLoaded = (async () => {
      try {
        const f = await loadShopFile('shop-revoked.json', LOCAL_SHOP_REVOKED, []);
        const now = Date.now();
        for (const e of (Array.isArray(f.data) ? f.data : [])) {
          if (e && e.nonce && e.exp > now) revokedNonces.set(String(e.nonce), Number(e.exp));
        }
      } catch (e) { console.warn('[warn] revoked token list load failed'); }
    })();
  }
  return revokedLoaded;
}
async function persistRevoked() {
  const now = Date.now();
  for (const [nonce, exp] of revokedNonces) if (exp < now) revokedNonces.delete(nonce);
  const list = [...revokedNonces].map(([nonce, exp]) => ({ nonce, exp }));
  await withShopLock(() => shopRetry(async () => {
    const f = await loadShopFile('shop-revoked.json', LOCAL_SHOP_REVOKED, []);
    // 合并磁盘上已有条目，避免并发退出互相覆盖
    for (const e of (Array.isArray(f.data) ? f.data : [])) {
      if (e && e.nonce && e.exp > now && !revokedNonces.has(String(e.nonce))) {
        revokedNonces.set(String(e.nonce), Number(e.exp));
        list.push({ nonce: String(e.nonce), exp: Number(e.exp) });
      }
    }
    await saveShopFile('shop-revoked.json', LOCAL_SHOP_REVOKED, list, f.sha);
  }));
}
function adminPassFingerprint() {
  return crypto.createHmac('sha256', SIGN_KEY).update('admin-pass:' + ADMIN_PASSWORD).digest('hex').slice(0, 16);
}
function newAdminSession(remember) {
  const exp = Date.now() + (remember ? REMEMBER_MS : SESSION_MS);
  const payload = { account: ADMIN_EMAIL, name: '管理员', role: 'admin', exp, remember: !!remember, nonce: crypto.randomBytes(12).toString('hex'), pv: adminPassFingerprint() };
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const sig = crypto.createHmac('sha256', SIGN_KEY).update(body).digest('base64url');
  return { token: 'v1.' + body + '.' + sig, expiresAt: new Date(exp).toISOString(), remember: !!remember };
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
  if (!p || !p.exp || Date.now() > p.exp) return null;
  await ensureRevokedLoaded();
  if (revokedNonces.has(p.nonce)) return null;
  // 只认管理员令牌；旧云站普通用户令牌一律无效
  if (p.role !== 'admin' || !ADMIN_EMAIL || p.account !== ADMIN_EMAIL) return null;
  if (p.pv !== adminPassFingerprint()) return null;
  return { token, account: p.account, name: '管理员', role: 'admin', exp: p.exp, remember: !!p.remember, nonce: p.nonce };
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a)), bb = Buffer.from(String(b));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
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
const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'same-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Strict-Transport-Security': 'max-age=31536000',
  // 内联脚本/样式需 unsafe-inline；商品图片只许 https（与后端校验一致）
  'Content-Security-Policy': "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' https: data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'; object-src 'none'",
};
function send(res, obj, code = 200) {
  res.writeHead(code, { ...SECURITY_HEADERS, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(JSON.stringify(obj));
}
// 限流 IP：只取代理追加的最后一个 x-forwarded-for（客户端伪造的前段不作数），无代理头时用真实连接地址；
// 并与真实连接地址组合成键，避免不同代理后同一伪造值串扰。
function clientIpKey(req) {
  const remote = (req.socket && req.socket.remoteAddress) || '';
  const xff = String(req.headers['x-forwarded-for'] || '').split(',').map((x) => x.trim()).filter(Boolean);
  const client = xff.length ? xff[xff.length - 1] : remote;
  return client + '|' + remote;
}
const loginFails = new Map();
const loginAccountFails = new Map(); // account -> {n, at, lockedUntil}
const LOGIN_IP_MAX = 10, LOGIN_ACCOUNT_MAX = 5, LOGIN_WINDOW_MS = 600000, LOGIN_LOCK_MS = 600000;
function tooManyLoginFails(ip) {
  const f = loginFails.get(ip);
  return !!(f && Date.now() - f.at < LOGIN_WINDOW_MS && f.n >= LOGIN_IP_MAX);
}
function recordLoginFail(ip) {
  const f = loginFails.get(ip);
  if (!f || Date.now() - f.at >= LOGIN_WINDOW_MS) loginFails.set(ip, { n: 1, at: Date.now() });
  else { f.n++; f.at = Date.now(); }
}
function accountLocked(account) {
  const f = loginAccountFails.get(account);
  return !!(f && f.lockedUntil && Date.now() < f.lockedUntil);
}
function recordAccountFail(account) {
  const now = Date.now();
  let f = loginAccountFails.get(account);
  if (!f || now - f.at >= LOGIN_WINDOW_MS) { f = { n: 0, at: now, lockedUntil: 0 }; loginAccountFails.set(account, f); }
  f.n++; f.at = now;
  if (f.n >= LOGIN_ACCOUNT_MAX) { f.lockedUntil = now + LOGIN_LOCK_MS; f.n = 0; }
}
function clearLoginFails(ip, account) { loginFails.delete(ip); loginAccountFails.delete(account); }
// 定期清理限流计数表过期项，防止只增不删
setInterval(() => {
  const now = Date.now();
  for (const [k, f] of loginFails) if (now - f.at >= LOGIN_WINDOW_MS) loginFails.delete(k);
  for (const [k, f] of loginAccountFails) if (now - f.at >= LOGIN_WINDOW_MS && !(f.lockedUntil && now < f.lockedUntil)) loginAccountFails.delete(k);
  for (const [k, arr] of shopOrderHits) {
    const kept = arr.filter((t) => now - t < 600000);
    if (kept.length) shopOrderHits.set(k, kept); else shopOrderHits.delete(k);
  }
  for (const [nonce, exp] of revokedNonces) if (exp < now) revokedNonces.delete(nonce);
}, 60000).unref();


// ---- 卡网商城系统（2026-12-24）：客户端 / 与 /shop，管理员后台在商城页内；旧云站功能已全部移除 ----
// 商品/订单/设置沿用 AES-256-GCM 加密存 GitHub homepage/*.json，本地无 token 时存 *.local.json。
// 不存礼品卡卡密，不做自动付款/自动发卡；订单提交后由店主手动联系付款与发货。
const LOCAL_SHOP_PRODUCTS = path.join(__dirname, 'shop-products.local.json');
const LOCAL_SHOP_ORDERS = path.join(__dirname, 'shop-orders.local.json');
const LOCAL_SHOP_SETTINGS = path.join(__dirname, 'shop-settings.local.json');
const LOCAL_SHOP_CATEGORIES = path.join(__dirname, 'shop-categories.local.json');
const SHOP_SETTINGS_DEFAULT = {
  shopName: '云站商城',
  announcement: '下单前请先确认商品的区服和面额与您的账户一致，不确定时请先联系客服。',
  contact: '待店主填写',
  paymentNote: '待店主填写',
  deliveryNote: '待店主填写',
};
const SHOP_ORDER_STATUSES = ['pending_contact', 'pending_payment', 'paid', 'delivered', 'cancelled'];

async function loadShopFile(name, localFile, fallback) {
  if (process.env.GITHUB_TOKEN) {
    const f = await ghFile(name);
    return { data: f.data == null ? fallback : f.data, sha: f.sha };
  }
  const f = loadLocal(name, localFile);
  return { data: f.data == null ? fallback : f.data, sha: null };
}
async function saveShopFile(name, localFile, data, sha) {
  if (process.env.GITHUB_TOKEN) return ghPut(name, data, sha);
  saveLocal(name, localFile, data);
}
const loadShopProducts = () => loadShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, []);
const loadShopOrders = () => loadShopFile('shop-orders.json', LOCAL_SHOP_ORDERS, []);
const loadShopCategories = () => loadShopFile('shop-categories.json', LOCAL_SHOP_CATEGORIES, ['礼品卡']);
async function loadShopSettings() {
  const f = await loadShopFile('shop-settings.json', LOCAL_SHOP_SETTINGS, {});
  return { settings: { ...SHOP_SETTINGS_DEFAULT, ...(f.data && typeof f.data === 'object' ? f.data : {}) }, sha: f.sha };
}

// 进程内串行化商城写操作，避免同一实例并发写互相覆盖；
// GitHub sha 冲突（409/422）时由调用方重新加载后重试，不静默覆盖。
let shopWriteQueue = Promise.resolve();
function withShopLock(fn) {
  const run = shopWriteQueue.then(fn, fn);
  shopWriteQueue = run.then(() => {}, () => {});
  return run;
}
function isGhConflict(e) { return e && (e.message === 'gh409' || e.message === 'gh422'); }
async function shopRetry(fn) {
  let lastErr;
  for (let i = 0; i < 3; i++) {
    try { return await fn(); } catch (e) { lastErr = e; if (!isGhConflict(e)) throw e; }
  }
  const err = new Error('数据刚被更新，请刷新后重试');
  err.statusCode = 409;
  throw err;
}

function shopStr(v, max) { return String(v == null ? '' : v).trim().slice(0, max); }
function shopPrice(v, required) {
  if (v === '' || v == null) return required ? null : null;
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0 || n > 1000000) return undefined;
  return Math.round(n * 100) / 100;
}
function shopInt(v, min, max) {
  const n = Number(v);
  if (!Number.isInteger(n) || n < min || n > max) return undefined;
  return n;
}
// 校验并归一化商品输入；返回 {product} 或 {error}
function validateProductInput(b, existing) {
  const src = { ...(existing || {}), ...(b || {}) };
  const name = shopStr(src.name, 80);
  if (!name) return { error: '商品名称不能为空' };
  const price = shopPrice(src.price, true);
  if (price === null || price === undefined) return { error: '售价必须是大于 0 的数字' };
  let originalPrice = null;
  if (src.originalPrice !== '' && src.originalPrice != null) {
    originalPrice = shopPrice(src.originalPrice, false);
    if (originalPrice === undefined) return { error: '原价必须是大于 0 的数字' };
  }
  const stock = shopInt(src.stock == null ? 0 : src.stock, 0, 100000);
  if (stock === undefined) return { error: '库存必须是 0 到 100000 的整数' };
  const sortOrder = shopInt(src.sortOrder == null ? 0 : src.sortOrder, -10000, 10000);
  if (sortOrder === undefined) return { error: '排序必须是整数' };
  const imageUrl = shopStr(src.imageUrl, 500);
  if (imageUrl && !/^https:\/\/[^\s"'<>]+$/i.test(imageUrl)) return { error: '图片链接只允许 https 地址' };
  const now = new Date().toISOString();
  return {
    product: {
      id: existing ? existing.id : 'p' + Date.now().toString(36) + crypto.randomBytes(4).toString('hex'),
      name,
      category: shopStr(src.category, 40) || '礼品卡',
      region: shopStr(src.region, 40),
      denomination: shopStr(src.denomination, 40),
      price,
      originalPrice,
      stock,
      imageUrl,
      summary: shopStr(src.summary, 200),
      description: shopStr(src.description, 2000),
      active: src.active === true || src.active === 'true' || src.active === 1,
      sortOrder,
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now,
    },
  };
}
function publicProduct(p) {
  return {
    id: p.id, name: p.name, category: p.category || '', region: p.region || '',
    denomination: p.denomination || '', price: p.price, originalPrice: p.originalPrice || null,
    stock: p.stock, imageUrl: p.imageUrl || '', summary: p.summary || '',
    description: p.description || '', sortOrder: p.sortOrder || 0,
  };
}
function sortProducts(list) {
  return [...list].sort((a, b) => (a.sortOrder || 0) - (b.sortOrder || 0) || String(a.createdAt || '').localeCompare(String(b.createdAt || '')));
}
async function requireShopAdmin(req, res) {
  const s = await getSession(req);
  if (!s) { send(res, { error: '请先登录' }, 401); return null; }
  if (s.banned || s.role !== 'admin') { send(res, { error: '无权限' }, 403); return null; }
  return s;
}
// 订单限流：同一 IP 10 分钟最多 10 单；相同 requestId 幂等返回原订单防重复提交
const shopOrderHits = new Map();
function shopOrderRateLimited(ip) {
  const now = Date.now();
  const arr = (shopOrderHits.get(ip) || []).filter((t) => now - t < 600000);
  shopOrderHits.set(ip, arr);
  return arr.length >= 10;
}
function recordShopOrderHit(ip) {
  const arr = shopOrderHits.get(ip) || [];
  arr.push(Date.now());
  shopOrderHits.set(ip, arr);
}
// 未确认订单（待联系/待付款）30 分钟未确认自动取消并释放库存，防假订单占库存；已付款/已发货不释放。
const ORDER_EXPIRE_MS = 30 * 60 * 1000;
const ORDER_MAX_QUANTITY = 5;
function expireStaleOrders(orders, products) {
  const now = Date.now();
  let changed = false, stockChanged = false;
  for (const o of orders) {
    if (!o || (o.status !== 'pending_contact' && o.status !== 'pending_payment')) continue;
    const base = Date.parse(o.expireBaseAt || o.createdAt || '');
    if (!Number.isFinite(base) || now - base < ORDER_EXPIRE_MS) continue;
    if (o.stockDeducted !== false) {
      const prod = products.find((x) => x && x.id === o.productId);
      if (prod) { prod.stock = (prod.stock || 0) + (o.quantity || 0); prod.updatedAt = new Date(now).toISOString(); stockChanged = true; }
      o.stockDeducted = false;
    }
    o.status = 'cancelled';
    o.cancelReason = '未确认超时自动取消，库存已释放';
    o.expiredAt = new Date(now).toISOString();
    o.updatedAt = o.expiredAt;
    changed = true;
  }
  return { changed, stockChanged };
}
// 懒执行释放：相关路径进入前调用（自带锁，勿在 withShopLock 回调内调用以免死等）
async function releaseExpiredOrders() {
  await withShopLock(() => shopRetry(async () => {
    const ordersFile = await loadShopOrders();
    const orders = Array.isArray(ordersFile.data) ? ordersFile.data : [];
    const productsFile = await loadShopProducts();
    const products = Array.isArray(productsFile.data) ? productsFile.data : [];
    const r = expireStaleOrders(orders, products);
    if (!r.changed) return;
    if (r.stockChanged) await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, products, productsFile.sha);
    await saveShopFile('shop-orders.json', LOCAL_SHOP_ORDERS, orders, ordersFile.sha);
  }));
}

const SHOP_HTML = `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>云站商城</title>
<meta name="build" content="shop-secure-20261229">
<style>
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif;background:#f5f5f7;color:#1d1d1f}
a{color:inherit;text-decoration:none}.wrap{max-width:1080px;margin:auto;padding:0 16px 60px}
header{position:sticky;top:0;z-index:20;background:rgba(251,251,253,.88);backdrop-filter:blur(18px);border-bottom:1px solid #e5e5ea}
.nav{max-width:1080px;margin:auto;padding:12px 16px;display:flex;align-items:center;gap:14px;flex-wrap:wrap}
.logo{font-size:21px;font-weight:800}.logo span{color:#0071e3}.nav nav{display:flex;gap:14px;color:#555;font-size:14px;margin-left:auto;flex-wrap:wrap}
.btn{background:#0071e3;color:#fff;border:0;padding:9px 18px;border-radius:99px;font-size:14px;font-weight:700;cursor:pointer}
.btn.ghost{background:#fff;color:#0071e3;border:1px solid #d2d2d7}.btn.danger{background:#d70015}.btn.small{padding:6px 13px;font-size:13px}
.btn:disabled{background:#c7c7cc;cursor:not-allowed}
.hero{padding:38px 0 8px}.eyebrow{color:#0071e3;font-weight:700}.hero h1{font-size:clamp(32px,6vw,54px);line-height:1.1;margin:8px 0}
.hero p{color:#6e6e73;font-size:17px;line-height:1.65;max-width:720px}
.notice{background:#fff8e6;border:1px solid #f2d48a;border-radius:18px;padding:15px 18px;line-height:1.7;margin:18px 0;white-space:pre-wrap}
.chips{display:flex;gap:9px;overflow:auto;padding:10px 0 16px}.chip{white-space:nowrap;background:#fff;border:1px solid #e5e5ea;padding:8px 16px;border-radius:99px;cursor:pointer;font-size:14px}
.chip.on{background:#1d1d1f;color:#fff}
.search{width:100%;padding:13px 16px;border:1px solid #d2d2d7;border-radius:14px;font-size:16px;background:#fff}
.steps{display:grid;grid-template-columns:repeat(4,1fr);gap:13px;margin:18px 0 8px}
.step,.card,.panel{background:#fff;border-radius:20px;padding:19px;box-shadow:0 8px 28px rgba(0,0,0,.05)}
.num{width:33px;height:33px;border-radius:50%;background:#0071e3;color:#fff;display:grid;place-items:center;font-weight:800}
.step h3{margin:11px 0 5px;font-size:16px}.step p,.card p,.panel p{color:#6e6e73;line-height:1.65;margin:6px 0}
h2{font-size:28px;margin:36px 0 15px}.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:15px}
.art{height:145px;border-radius:15px;background:linear-gradient(135deg,#111,#3a3a3c 55%,#0071e3);color:#fff;display:flex;flex-direction:column;justify-content:flex-end;padding:17px;margin:-5px -5px 15px;overflow:hidden}
.art img{width:100%;height:100%;object-fit:cover;border-radius:10px}.art b{font-size:24px}.art small{opacity:.82}
.price{font-size:23px;font-weight:800;margin-top:8px}.price s{font-size:14px;color:#86868b;font-weight:400;margin-left:7px}
.tag{display:inline-block;background:#e8f2ff;color:#0066cc;padding:3px 9px;border-radius:99px;font-size:12px;font-weight:700;margin-right:6px}
.tag.off{background:#f2f2f7;color:#86868b}.stock{font-size:13px;color:#6e6e73}
.empty{background:#fff;border-radius:20px;padding:34px 20px;text-align:center;color:#6e6e73;line-height:1.7}
.faq details{background:#fff;border-radius:15px;padding:15px 18px;margin:9px 0}.faq summary{font-weight:700;cursor:pointer}.faq p{color:#6e6e73;line-height:1.7;white-space:pre-wrap}
footer{color:#86868b;font-size:13px;line-height:1.75;padding-top:32px}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.42);z-index:40;display:none;align-items:flex-end;justify-content:center}
.modal.open{display:flex}.sheet{background:#fff;width:min(560px,100%);max-height:92vh;overflow:auto;border-radius:24px 24px 0 0;padding:24px}
@media(min-width:700px){.modal{align-items:center}.sheet{border-radius:24px}}
.sheet h3{margin:0 0 6px;font-size:22px}.sheet .sub{color:#6e6e73;line-height:1.6}
label{display:block;font-size:14px;font-weight:700;margin:15px 0 6px}
input,textarea,select{width:100%;padding:12px 13px;border:1px solid #d2d2d7;border-radius:12px;font-size:16px;background:#fff;font-family:inherit}
textarea{min-height:82px;resize:vertical}.row{display:grid;grid-template-columns:1fr 1fr;gap:12px}
.msg{margin-top:13px;line-height:1.6;font-size:14px}.msg.err{color:#d70015}.msg.ok{color:#248a3d}
.check{display:flex;gap:9px;align-items:center;font-weight:400}.check input{width:auto}
#adminPanel{display:none;margin-top:34px}.adminTabs{display:flex;gap:9px;flex-wrap:wrap;margin:14px 0}
.adminItem{background:#fff;border-radius:16px;padding:15px 17px;margin:10px 0;box-shadow:0 5px 20px rgba(0,0,0,.04)}
.adminItem .acts{display:flex;gap:8px;flex-wrap:wrap;margin-top:11px}
@media(max-width:760px){.steps{grid-template-columns:1fr 1fr}.grid{grid-template-columns:1fr}.row{grid-template-columns:1fr}.nav nav{order:3;width:100%}}
</style></head><body>
<header><div class="nav">
<div class="logo" id="logo">云站<span>商城</span></div>
<nav><a href="#products">商品</a><a href="#guide">使用说明</a><a href="#faq">常见问题</a><a href="#" id="queryLink">订单查询</a></nav>
<button class="btn ghost small" id="adminBtn" style="display:none">商品后台</button>
<button class="btn small" id="authBtn">登录</button>
</div></header>
<main class="wrap">
<section class="hero">
<div class="eyebrow">Apple 礼品卡</div>
<h1>选对区服和面额，<br>再下单。</h1>
<p>先确认您的 Apple 账户所属国家/地区，再选择对应区服和面额的礼品卡。提交订单后，店主会按您留下的联系方式与您确认付款和发货。</p>
<div class="notice" id="announcement">加载中…</div>
<input class="search" id="search" placeholder="搜索商品、区服或面额">
<div class="chips" id="chips"></div>
</section>
<section class="steps">
<div class="step"><div class="num">1</div><h3>选区服面额</h3><p>先核对账户地区，再选需要的面额。</p></div>
<div class="step"><div class="num">2</div><h3>提交订单</h3><p>填写联系人和邮箱或联系方式。</p></div>
<div class="step"><div class="num">3</div><h3>确认付款</h3><p id="stepPay">待店主填写</p></div>
<div class="step"><div class="num">4</div><h3>查收发货</h3><p id="stepDelivery">待店主填写</p></div>
</section>

<section id="adminPanel">
<h2>商品后台</h2>
<div class="adminTabs">
<button class="btn small" data-tab="products">商品管理</button>
<button class="btn ghost small" data-tab="orders">订单</button>
<button class="btn ghost small" data-tab="categories">分类管理</button>
<button class="btn ghost small" data-tab="settings">商城设置</button>
</div>
<div id="tab-products">
<form class="panel" id="productForm">
<h3 id="productFormTitle" style="margin-top:0">添加商品</h3>
<input type="hidden" id="pf-id">
<label>商品名称 *</label><input id="pf-name" maxlength="80" placeholder="例如：Apple 礼品卡 美区 25 美元">
<div class="row"><div><label>分类</label><input id="pf-category" maxlength="40" placeholder="礼品卡" list="categoryList"><datalist id="categoryList"></datalist></div>
<div><label>区服</label><input id="pf-region" maxlength="40" placeholder="美区 / 港区 / 中国区"></div></div>
<div class="row"><div><label>面额</label><input id="pf-denomination" maxlength="40" placeholder="25 美元"></div>
<div><label>库存 *</label><input id="pf-stock" type="number" min="0" step="1" value="0"></div></div>
<div class="row"><div><label>售价（元）*</label><input id="pf-price" type="number" min="0" step="0.01" placeholder="例如 185"></div>
<div><label>原价（元，可选）</label><input id="pf-originalPrice" type="number" min="0" step="0.01"></div></div>
<div class="row"><div><label>排序（小在前）</label><input id="pf-sortOrder" type="number" step="1" value="0"></div>
<div><label>图片链接（https，可选）</label><input id="pf-imageUrl" maxlength="500" placeholder="https://…"></div></div>
<label>简介</label><input id="pf-summary" maxlength="200" placeholder="一句话介绍">
<label>详情 / 使用说明</label><textarea id="pf-description" maxlength="2000"></textarea>
<label class="check"><input type="checkbox" id="pf-active" checked> 上架（客户端可见）</label>
<div style="display:flex;gap:9px;margin-top:17px;flex-wrap:wrap">
<button class="btn" type="submit">保存商品</button>
<button class="btn ghost" type="button" id="pf-cancel" style="display:none">取消编辑</button>
</div><div class="msg" id="pf-msg"></div>
</form>
<div id="adminProducts"></div>
</div>
<div id="tab-orders" style="display:none"><div id="adminOrders"></div></div>
<div id="tab-categories" style="display:none">
<form class="panel" id="categoryForm"><h3 style="margin-top:0">添加分类</h3>
<label>分类名称</label><input id="cf-name" maxlength="40" placeholder="例如：美区礼品卡">
<div style="margin-top:15px"><button class="btn" type="submit">添加分类</button></div>
<div class="msg" id="cf-msg"></div></form>
<div id="adminCategories"></div></div>
<div id="tab-settings" style="display:none">
<form class="panel" id="settingsForm">
<label>店名</label><input id="sf-shopName" maxlength="40">
<label>公告 / 重要提示</label><textarea id="sf-announcement" maxlength="600"></textarea>
<label>客服联系方式</label><input id="sf-contact" maxlength="120">
<label>付款说明</label><textarea id="sf-paymentNote" maxlength="600"></textarea>
<label>发货说明</label><textarea id="sf-deliveryNote" maxlength="600"></textarea>
<div style="margin-top:17px"><button class="btn" type="submit">保存设置</button></div>
<div class="msg" id="sf-msg"></div>
</form></div>
</section>

<h2 id="products">商品</h2>
<section class="grid" id="grid"></section>
<div class="empty" id="empty" style="display:none">暂时还没有上架商品。<br>店主在后台添加并上架后，这里会立即显示。</div>

<h2 id="guide">怎么选、怎么用</h2>
<section class="panel">
<p><b>第一步看区服：</b>打开 App Store，确认当前 Apple 账户所属国家/地区，礼品卡通常只能兑换到对应区服的账户。</p>
<p><b>第二步看面额：</b>按实际需要选择面额，不要只看价格买错区服。</p>
<p><b>第三步兑换：</b>收到卡后，在 App Store 的兑换入口按官方提示操作。卡密不要发给陌生人，也不要在非官方页面填写。</p>
</section>
<h2 id="faq">常见问题</h2>
<section class="faq">
<details><summary>怎么付款？</summary><p id="faqPay">待店主填写</p></details>
<details><summary>怎么发货、多久到？</summary><p id="faqDelivery">待店主填写</p></details>
<details><summary>怎么联系客服？</summary><p id="faqContact">待店主填写</p></details>
<details><summary>买错区服怎么办？</summary><p>下单前请先核对账户区服；如已下单，请尽快按页面上的客服联系方式联系店主确认，兑换前不要把卡密发给任何人。</p></details>
</section>
<footer>本站不是 Apple 官方网站，Apple 及相关商标归其权利人所有。商品的区服、面额、价格、库存与售后规则以页面展示及店主确认内容为准。</footer>
</main>

<div class="modal" id="orderModal"><div class="sheet">
<h3 id="orderTitle">提交订单</h3><div class="sub" id="orderSub"></div>
<form id="orderForm">
<label>数量 *（单笔最多 5 张）</label><input id="of-qty" type="number" min="1" max="5" step="1" value="1">
<label>联系人 *</label><input id="of-name" maxlength="40" placeholder="怎么称呼您">
<label>邮箱或联系方式 *</label><input id="of-contact" maxlength="120" placeholder="邮箱 / 微信 / 手机号">
<label>备注</label><textarea id="of-note" maxlength="300" placeholder="可选"></textarea>
<div class="sub" id="orderTotal" style="margin-top:13px;font-weight:700"></div>
<div style="display:flex;gap:9px;margin-top:17px;flex-wrap:wrap">
<button class="btn" type="submit" id="orderSubmit">提交订单</button>
<button class="btn ghost" type="button" data-close="orderModal">取消</button></div>
<div class="msg" id="of-msg"></div>
</form></div></div>

<div class="modal" id="detailModal"><div class="sheet">
<h3 id="detailTitle"></h3><div class="sub" id="detailSub"></div>
<div id="detailBody" style="line-height:1.75;color:#444;margin-top:12px;white-space:pre-wrap"></div>
<div class="price" id="detailPrice"></div><div class="stock" id="detailStock"></div>
<div style="display:flex;gap:9px;margin-top:17px;flex-wrap:wrap">
<button class="btn" id="detailOrder">立即下单</button>
<button class="btn ghost" data-close="detailModal">关闭</button></div>
</div></div>

<div class="modal" id="queryModal"><div class="sheet">
<h3>订单查询</h3><div class="sub">输入下单时的订单号和联系方式查询状态。</div>
<form id="queryForm">
<label>订单号</label><input id="qf-orderNo" maxlength="40" placeholder="例如 S…">
<label>下单联系方式</label><input id="qf-contact" maxlength="120" placeholder="邮箱 / 微信 / 手机号">
<div style="display:flex;gap:9px;margin-top:17px;flex-wrap:wrap">
<button class="btn" type="submit">查询</button>
<button class="btn ghost" type="button" data-close="queryModal">取消</button></div>
<div class="msg" id="qf-msg"></div>
</form></div></div>

<div class="modal" id="loginModal"><div class="sheet">
<h3>登录</h3><div class="sub">仅管理员登录。登录后可进入商品后台添加商品、管理订单。</div>
<form id="loginForm">
<label>账号 / 邮箱</label><input id="lf-account" autocomplete="username">
<label>密码</label><input id="lf-pass" type="password" autocomplete="current-password">
<label class="check"><input type="checkbox" id="lf-remember"> 记住登录（7 天）</label>
<div style="display:flex;gap:9px;margin-top:17px;flex-wrap:wrap">
<button class="btn" type="submit">登录</button>
<button class="btn ghost" type="button" data-close="loginModal">取消</button></div>
<div class="msg" id="lf-msg"></div>
</form></div></div>

<script>
window.__SHOP_BUILD__='shop-secure-20261229';
window.addEventListener('error', function (e) {
  var a = document.getElementById('announcement');
  if (a && a.textContent.indexOf('加载中') === 0) {
    a.textContent = '页面脚本出错：' + (e.message || '未知错误') + '，请刷新重试。';
  }
});
(function () {
  'use strict';

  var STATUS = {
    pending_contact: '待联系',
    pending_payment: '待付款',
    paid: '已付款',
    delivered: '已发货',
    cancelled: '已取消'
  };

  var state = {
    products: [],
    categories: [],
    settings: null,
    me: null,
    category: '全部',
    orderProduct: null,
    detailProduct: null,
    adminProducts: []
  };

  function $(id) { return document.getElementById(id); }

  function trimStr(v) {
    var t = String(v == null ? '' : v);
    var a = 0;
    var b = t.length;
    while (a < b && t.charCodeAt(a) <= 32) a++;
    while (b > a && t.charCodeAt(b - 1) <= 32) b--;
    return t.slice(a, b);
  }

  function esc(s) {
    return String(s == null ? '' : s)
      .split('&').join('&amp;')
      .split('<').join('&lt;')
      .split('>').join('&gt;')
      .split('"').join('&quot;')
      .split("'").join('&#39;');
  }

  function money(n) {
    var v = Number(n);
    if (!isFinite(v)) v = 0;
    var t = v.toFixed(2);
    if (t.slice(-3) === '.00') t = t.slice(0, -3);
    return '¥' + t;
  }

  function getToken() {
    try {
      return sessionStorage.getItem('session_token') ||
        localStorage.getItem('remember_token') ||
        localStorage.getItem('cloudsite_token') || '';
    } catch (e) { return ''; }
  }

  function setToken(t, remember) {
    try {
      localStorage.removeItem('remember_token');
      localStorage.removeItem('cloudsite_token');
      sessionStorage.removeItem('session_token');
      if (t) {
        if (remember === true) localStorage.setItem('remember_token', t);
        else sessionStorage.setItem('session_token', t);
      }
    } catch (e) {}
  }

  function api(path, opts) {
    opts = opts || {};
    var headers = { 'Content-Type': 'application/json' };
    var t = getToken();
    if (t) headers.Authorization = 'Bearer ' + t;
    var init = { method: opts.method || 'GET', headers: headers };
    if (opts.body !== undefined) init.body = JSON.stringify(opts.body);
    return fetch(path, init).then(function (r) {
      return r.json().then(function (j) { return { ok: r.ok, j: j }; },
        function () { return { ok: r.ok, j: {} }; });
    }).then(function (x) {
      if (!x.ok) throw new Error((x.j && x.j.error) || '请求失败');
      return x.j;
    });
  }

  function openModal(id) { $(id).classList.add('open'); }
  function closeModal(id) { $(id).classList.remove('open'); }

  function bindModals() {
    var closers = document.querySelectorAll('[data-close]');
    for (var i = 0; i < closers.length; i++) {
      closers[i].onclick = function () {
        closeModal(this.getAttribute('data-close'));
      };
    }
    var modals = document.querySelectorAll('.modal');
    for (var k = 0; k < modals.length; k++) {
      modals[k].addEventListener('click', function (e) {
        if (e.target === this) this.classList.remove('open');
      });
    }
  }

  function setText(id, text) { var el = $(id); if (el) el.textContent = text; }
  function setValue(id, value) { var el = $(id); if (el) el.value = value; }

  function renderSettings(s) {
    state.settings = s || {};
    var name = state.settings.shopName || '云站商城';
    document.title = name;
    setText('logo', name);
    setText('announcement', state.settings.announcement || '');
    setText('stepPay', state.settings.paymentNote || '待店主填写');
    setText('stepDelivery', state.settings.deliveryNote || '待店主填写');
    setText('faqPay', state.settings.paymentNote || '待店主填写');
    setText('faqDelivery', state.settings.deliveryNote || '待店主填写');
    setText('faqContact', state.settings.contact || '待店主填写');
    setValue('sf-shopName', state.settings.shopName || '');
    setValue('sf-announcement', state.settings.announcement || '');
    setValue('sf-contact', state.settings.contact || '');
    setValue('sf-paymentNote', state.settings.paymentNote || '');
    setValue('sf-deliveryNote', state.settings.deliveryNote || '');
  }

  function renderChips() {
    var cats = ['全部'];
    var i, c;
    for (i = 0; i < state.categories.length; i++) {
      c = state.categories[i];
      if (cats.indexOf(c) < 0) cats.push(c);
    }
    for (i = 0; i < state.products.length; i++) {
      c = state.products[i].category || '礼品卡';
      if (cats.indexOf(c) < 0) cats.push(c);
    }
    var opts = '';
    for (i = 0; i < state.categories.length; i++) {
      opts += '<option value="' + esc(state.categories[i]) + '">';
    }
    $('categoryList').innerHTML = opts;
    var html = '';
    for (i = 0; i < cats.length; i++) {
      html += '<button class="chip' + (state.category === cats[i] ? ' on' : '') +
        '" data-cat="' + esc(cats[i]) + '">' + esc(cats[i]) + '</button>';
    }
    $('chips').innerHTML = html;
    var btns = document.querySelectorAll('[data-cat]');
    for (i = 0; i < btns.length; i++) {
      btns[i].onclick = function () {
        state.category = this.getAttribute('data-cat');
        renderChips();
        renderProducts();
      };
    }
  }

  function findProduct(id) {
    for (var i = 0; i < state.products.length; i++) {
      if (state.products[i].id === id) return state.products[i];
    }
    return null;
  }

  function renderProducts() {
    var q = trimStr($('search').value).toLowerCase();
    var list = [];
    var i, p;
    for (i = 0; i < state.products.length; i++) {
      p = state.products[i];
      if (state.category !== '全部' && (p.category || '礼品卡') !== state.category) continue;
      var hay = (p.name + ' ' + (p.region || '') + ' ' + (p.denomination || '') +
        ' ' + (p.category || '')).toLowerCase();
      if (q && hay.indexOf(q) < 0) continue;
      list.push(p);
    }
    $('empty').style.display = list.length ? 'none' : 'block';
    var html = '';
    for (i = 0; i < list.length; i++) {
      p = list[i];
      var art;
      if (p.imageUrl && p.imageUrl.indexOf('https://') === 0) {
        art = '<div class="art" style="padding:0"><img src="' + esc(p.imageUrl) + '" alt=""></div>';
      } else {
        art = '<div class="art"><small>APPLE GIFT CARD</small><b>' +
          esc(p.region || p.category || '礼品卡') + '</b><small>' +
          esc(p.denomination || '') + '</small></div>';
      }
      html += '<article class="card">' + art;
      html += '<span class="tag">' + esc(p.category || '礼品卡') + '</span>';
      if (p.region) html += '<span class="tag">' + esc(p.region) + '</span>';
      html += '<h3>' + esc(p.name) + '</h3>';
      if (p.summary) html += '<p>' + esc(p.summary) + '</p>';
      if (p.description) html += '<p>' + esc(p.description) + '</p>';
      html += '<div class="price">' + money(p.price);
      if (p.originalPrice) html += '<s>' + money(p.originalPrice) + '</s>';
      html += '</div>';
      html += '<div class="stock">' + (p.stock > 0 ? '库存 ' + p.stock + ' 张' : '暂时缺货') + '</div>';
      html += '<div style="display:flex;gap:8px;margin-top:13px">';
      html += '<button class="btn ghost" style="flex:1" data-detail="' + esc(p.id) + '">详情</button>';
      html += '<button class="btn" style="flex:1" data-order="' + esc(p.id) + '"' +
        (p.stock > 0 ? '' : ' disabled') + '>' + (p.stock > 0 ? '立即下单' : '缺货') + '</button>';
      html += '</div></article>';
    }
    $('grid').innerHTML = html;
    var orderBtns = document.querySelectorAll('[data-order]');
    for (i = 0; i < orderBtns.length; i++) {
      orderBtns[i].onclick = function () { openOrder(this.getAttribute('data-order')); };
    }
    var detailBtns = document.querySelectorAll('[data-detail]');
    for (i = 0; i < detailBtns.length; i++) {
      detailBtns[i].onclick = function () { openDetail(this.getAttribute('data-detail')); };
    }
  }

  function loadShop() {
    return Promise.all([
      api('/api/shop/settings'),
      api('/api/shop/products'),
      api('/api/shop/categories')
    ]).then(function (r) {
      renderSettings(r[0]);
      state.products = r[1] || [];
      state.categories = r[2] || [];
      renderChips();
      renderProducts();
    }).catch(function () {
      setText('announcement', '加载失败，请刷新重试。');
    });
  }

  function openDetail(id) {
    var p = findProduct(id);
    if (!p) return;
    state.detailProduct = p;
    setText('detailTitle', p.name);
    var sub = p.category || '';
    if (p.region) sub += ' · ' + p.region;
    if (p.denomination) sub += ' · ' + p.denomination;
    setText('detailSub', sub);
    var nl = String.fromCharCode(10);
    var body = '';
    if (p.summary) body += p.summary + nl + nl;
    body += p.description || '暂无详细说明，下单前可联系客服确认。';
    setText('detailBody', body);
    setText('detailPrice', money(p.price));
    setText('detailStock', p.stock > 0 ? '库存 ' + p.stock + ' 张' : '暂时缺货');
    $('detailOrder').disabled = p.stock <= 0;
    openModal('detailModal');
  }

  function openOrder(id) {
    var p = findProduct(id);
    if (!p) return;
    state.orderProduct = p;
    setText('orderTitle', '提交订单');
    setText('orderSub', p.name + ' · ' + money(p.price) + ' / 张 · 库存 ' + p.stock);
    $('of-qty').value = 1;
    $('of-qty').max = p.stock > 5 ? 5 : p.stock;
    $('of-msg').textContent = '';
    $('of-msg').className = 'msg';
    updateTotal();
    openModal('orderModal');
  }

  function updateTotal() {
    var p = state.orderProduct;
    if (!p) return;
    var q = parseInt($('of-qty').value, 10);
    if (!q || q < 1) q = 1;
    setText('orderTotal', '合计 ' + money(p.price * q) + '（提交后店主联系您确认付款）');
  }

  function renderAuth() {
    var me = state.me;
    var logged = !!(me && !me.guest);
    var isAdmin = logged && me.role === 'admin';
    setText('authBtn', logged ? '管理员 · 退出' : '管理员登录');
    $('adminBtn').style.display = isAdmin ? 'inline-block' : 'none';
    if (!isAdmin) $('adminPanel').style.display = 'none';
  }

  function loadMe() {
    if (!getToken()) {
      state.me = { guest: true };
      renderAuth();
      return Promise.resolve();
    }
    return api('/api/me?light=1').then(function (me) {
      state.me = me;
      renderAuth();
    }).catch(function () {
      state.me = { guest: true };
      renderAuth();
    });
  }

  function showAdmin() {
    $('adminPanel').style.display = 'block';
    if ($('adminPanel').scrollIntoView) {
      $('adminPanel').scrollIntoView({ behavior: 'smooth' });
    }
    loadAdminProducts();
    loadAdminOrders();
    loadAdminCategories();
  }

  function loadAdminProducts() {
    return api('/api/admin/shop/products').then(function (list) {
      state.adminProducts = list || [];
      if (!state.adminProducts.length) {
        $('adminProducts').innerHTML = '<div class="empty">还没有商品，用上面的表单添加第一个。</div>';
        return;
      }
      var html = '';
      for (var i = 0; i < state.adminProducts.length; i++) {
        var p = state.adminProducts[i];
        html += '<div class="adminItem"><b>' + esc(p.name) + '</b> ';
        html += '<span class="tag' + (p.active ? '' : ' off') + '">' +
          (p.active ? '已上架' : '未上架') + '</span>';
        html += '<div class="stock">' + esc(p.category || '') + ' · ' + esc(p.region || '') +
          ' · ' + esc(p.denomination || '') + ' · ' + money(p.price) +
          ' · 库存 ' + p.stock + ' · 排序 ' + (p.sortOrder || 0) + '</div>';
        html += '<div class="acts">';
        html += '<button class="btn ghost small" data-edit="' + esc(p.id) + '">编辑</button>';
        html += '<button class="btn ghost small" data-toggle="' + esc(p.id) + '">' +
          (p.active ? '下架' : '上架') + '</button>';
        html += '<button class="btn danger small" data-del="' + esc(p.id) + '">删除</button>';
        html += '</div></div>';
      }
      $('adminProducts').innerHTML = html;
      bindAdminProductButtons();
    }).catch(function (e) {
      $('adminProducts').innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
    });
  }

  function bindAdminProductButtons() {
    var i, btns;
    btns = document.querySelectorAll('[data-edit]');
    for (i = 0; i < btns.length; i++) {
      btns[i].onclick = function () { editProduct(this.getAttribute('data-edit')); };
    }
    btns = document.querySelectorAll('[data-toggle]');
    for (i = 0; i < btns.length; i++) {
      btns[i].onclick = function () {
        var id = this.getAttribute('data-toggle');
        for (var k = 0; k < state.adminProducts.length; k++) {
          if (state.adminProducts[k].id === id) {
            var copy = {};
            for (var key in state.adminProducts[k]) copy[key] = state.adminProducts[k][key];
            copy.active = !copy.active;
            saveProduct(copy);
            break;
          }
        }
      };
    }
    btns = document.querySelectorAll('[data-del]');
    for (i = 0; i < btns.length; i++) {
      btns[i].onclick = function () {
        if (!confirm('确定删除这个商品？')) return;
        var id = this.getAttribute('data-del');
        api('/api/admin/shop/products/' + encodeURIComponent(id), { method: 'DELETE' })
          .then(function () { loadAdminProducts(); loadShop(); })
          .catch(function (e) { alert(e.message); });
      };
    }
  }

  function editProduct(id) {
    var p = null;
    for (var i = 0; i < state.adminProducts.length; i++) {
      if (state.adminProducts[i].id === id) p = state.adminProducts[i];
    }
    if (!p) return;
    setText('productFormTitle', '编辑商品');
    $('pf-cancel').style.display = 'inline-block';
    var fields = ['id', 'name', 'category', 'region', 'denomination', 'stock',
      'price', 'originalPrice', 'sortOrder', 'imageUrl', 'summary', 'description'];
    for (var k = 0; k < fields.length; k++) {
      setValue('pf-' + fields[k], p[fields[k]] == null ? '' : p[fields[k]]);
    }
    $('pf-active').checked = !!p.active;
    if ($('productForm').scrollIntoView) {
      $('productForm').scrollIntoView({ behavior: 'smooth' });
    }
  }

  function resetProductForm() {
    if ($('productForm').reset) $('productForm').reset();
    setValue('pf-id', '');
    setValue('pf-stock', 0);
    setValue('pf-sortOrder', 0);
    $('pf-active').checked = true;
    setText('productFormTitle', '添加商品');
    $('pf-cancel').style.display = 'none';
  }

  function saveProduct(p) {
    var isEdit = !!p.id;
    var path = isEdit
      ? '/api/admin/shop/products/' + encodeURIComponent(p.id)
      : '/api/admin/shop/products';
    return api(path, { method: isEdit ? 'PUT' : 'POST', body: p }).then(function () {
      resetProductForm();
      $('pf-msg').className = 'msg ok';
      $('pf-msg').textContent = '已保存，客户端已更新。';
      loadAdminProducts();
      loadShop();
    }).catch(function (e) {
      $('pf-msg').className = 'msg err';
      $('pf-msg').textContent = e.message;
    });
  }

  function loadAdminOrders() {
    return api('/api/admin/shop/orders').then(function (list) {
      list = list || [];
      if (!list.length) {
        $('adminOrders').innerHTML = '<div class="empty">还没有订单。</div>';
        return;
      }
      var html = '';
      for (var i = 0; i < list.length; i++) {
        var o = list[i];
        var opts = '';
        for (var key in STATUS) {
          opts += '<option value="' + key + '"' +
            (o.status === key ? ' selected' : '') + '>' + STATUS[key] + '</option>';
        }
        html += '<div class="adminItem"><b>' + esc(o.orderNo) + '</b> ';
        html += '<span class="tag">' + esc(STATUS[o.status] || o.status) + '</span>';
        html += '<div class="stock">' + esc(o.productName) + ' × ' + o.quantity +
          ' · 合计 ' + money(o.total) + '<br>联系人 ' + esc(o.customerName) +
          ' · ' + esc(o.contact);
        if (o.note) html += '<br>备注 ' + esc(o.note);
        html += '<br>' + esc(String(o.createdAt || '').split('T').join(' ').slice(0, 19)) + '</div>';
        html += '<div class="acts"><select id="os-' + esc(o.id) + '" style="width:auto">' +
          opts + '</select>';
        html += '<button class="btn small" data-order-save="' + esc(o.id) + '">保存状态</button>';
        html += '</div></div>';
      }
      $('adminOrders').innerHTML = html;
      var btns = document.querySelectorAll('[data-order-save]');
      for (var k = 0; k < btns.length; k++) {
        btns[k].onclick = function () {
          var id = this.getAttribute('data-order-save');
          api('/api/admin/shop/orders/' + encodeURIComponent(id), {
            method: 'PUT',
            body: { status: $('os-' + id).value }
          }).then(function () {
            loadAdminOrders();
            loadShop();
            loadAdminProducts();
          }).catch(function (e) { alert(e.message); });
        };
      }
    }).catch(function (e) {
      $('adminOrders').innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
    });
  }

  function loadAdminCategories() {
    return api('/api/admin/shop/categories').then(function (list) {
      state.categories = list || [];
      renderChips();
      if (!state.categories.length) {
        $('adminCategories').innerHTML = '<div class="empty">还没有分类。</div>';
        return;
      }
      var html = '';
      for (var i = 0; i < state.categories.length; i++) {
        var c = state.categories[i];
        html += '<div class="adminItem"><b>' + esc(c) + '</b><div class="acts">';
        html += '<button class="btn ghost small" data-cat-rename="' + esc(c) + '">改名</button>';
        html += '<button class="btn danger small" data-cat-del="' + esc(c) + '">删除</button>';
        html += '</div></div>';
      }
      $('adminCategories').innerHTML = html;
      var i2, btns;
      btns = document.querySelectorAll('[data-cat-rename]');
      for (i2 = 0; i2 < btns.length; i2++) {
        btns[i2].onclick = function () {
          var old = this.getAttribute('data-cat-rename');
          var name = prompt('分类改名为', old);
          if (!name || trimStr(name) === old) return;
          api('/api/admin/shop/categories/' + encodeURIComponent(old), {
            method: 'PUT',
            body: { name: name }
          }).then(function () {
            loadAdminCategories();
            loadAdminProducts();
            loadShop();
          }).catch(function (e) { alert(e.message); });
        };
      }
      btns = document.querySelectorAll('[data-cat-del]');
      for (i2 = 0; i2 < btns.length; i2++) {
        btns[i2].onclick = function () {
          if (!confirm('确定删除这个分类？')) return;
          var name = this.getAttribute('data-cat-del');
          api('/api/admin/shop/categories/' + encodeURIComponent(name), { method: 'DELETE' })
            .then(function () { loadAdminCategories(); loadShop(); })
            .catch(function (e) { alert(e.message); });
        };
      }
    }).catch(function (e) {
      $('adminCategories').innerHTML = '<div class="empty">' + esc(e.message) + '</div>';
    });
  }

  function bindEvents() {
    bindModals();

    $('search').addEventListener('input', renderProducts);

    $('detailOrder').onclick = function () {
      if (state.detailProduct) {
        closeModal('detailModal');
        openOrder(state.detailProduct.id);
      }
    };

    $('queryLink').onclick = function (e) {
      e.preventDefault();
      $('qf-msg').textContent = '';
      openModal('queryModal');
    };

    $('queryForm').addEventListener('submit', function (e) {
      e.preventDefault();
      api('/api/shop/orders/query', {
        method: 'POST',
        body: { orderNo: $('qf-orderNo').value, contact: $('qf-contact').value }
      }).then(function (o) {
        $('qf-msg').className = 'msg ok';
        $('qf-msg').textContent = '订单 ' + o.orderNo + '：' + o.productName +
          ' × ' + o.quantity + '，合计 ' + money(o.total) +
          '，状态：' + (STATUS[o.status] || o.status) + '。';
      }).catch(function (err) {
        $('qf-msg').className = 'msg err';
        $('qf-msg').textContent = err.message;
      });
    });

    $('of-qty').addEventListener('input', updateTotal);

    $('orderForm').addEventListener('submit', function (e) {
      e.preventDefault();
      var p = state.orderProduct;
      if (!p) return;
      $('orderSubmit').disabled = true;
      var requestId = 'r' + Date.now().toString(36) +
        Math.random().toString(36).slice(2, 10);
      api('/api/shop/orders', {
        method: 'POST',
        body: {
          productId: p.id,
          quantity: parseInt($('of-qty').value, 10),
          customerName: $('of-name').value,
          contact: $('of-contact').value,
          note: $('of-note').value,
          requestId: requestId
        }
      }).then(function (o) {
        $('of-msg').className = 'msg ok';
        $('of-msg').textContent = '订单已提交，订单号 ' + o.orderNo +
          '，合计 ' + money(o.total) +
          '。店主会按您留下的联系方式确认付款和发货，请留意消息。';
        loadShop();
      }).catch(function (err) {
        $('of-msg').className = 'msg err';
        $('of-msg').textContent = err.message;
      }).then(function () {
        $('orderSubmit').disabled = false;
      });
    });

    $('authBtn').onclick = function () {
      if (state.me && !state.me.guest) {
        api('/api/logout', { method: 'POST', body: {} })
          .catch(function () {})
          .then(function () {
            setToken('');
            state.me = { guest: true };
            renderAuth();
          });
      } else {
        openModal('loginModal');
      }
    };

    $('loginForm').addEventListener('submit', function (e) {
      e.preventDefault();
      api('/api/login', {
        method: 'POST',
        body: {
          account: $('lf-account').value,
          pass: $('lf-pass').value,
          remember: $('lf-remember').checked
        }
      }).then(function (r) {
        setToken(r.token, r.remember);
        closeModal('loginModal');
        return loadMe();
      }).then(function () {
        if (state.me && state.me.role === 'admin') showAdmin();
      }).catch(function (err) {
        $('lf-msg').className = 'msg err';
        $('lf-msg').textContent = err.message;
      });
    });

    $('adminBtn').onclick = function () { showAdmin(); };

    var tabs = document.querySelectorAll('[data-tab]');
    for (var i = 0; i < tabs.length; i++) {
      tabs[i].onclick = function () {
        var names = ['products', 'orders', 'categories', 'settings'];
        for (var k = 0; k < names.length; k++) {
          $('tab-' + names[k]).style.display =
            names[k] === this.getAttribute('data-tab') ? 'block' : 'none';
        }
      };
    }

    $('pf-cancel').onclick = function () { resetProductForm(); };

    $('productForm').addEventListener('submit', function (e) {
      e.preventDefault();
      saveProduct({
        id: $('pf-id').value || undefined,
        name: $('pf-name').value,
        category: $('pf-category').value,
        region: $('pf-region').value,
        denomination: $('pf-denomination').value,
        stock: parseInt($('pf-stock').value, 10),
        price: parseFloat($('pf-price').value),
        originalPrice: $('pf-originalPrice').value === ''
          ? null : parseFloat($('pf-originalPrice').value),
        sortOrder: parseInt($('pf-sortOrder').value || '0', 10),
        imageUrl: $('pf-imageUrl').value,
        summary: $('pf-summary').value,
        description: $('pf-description').value,
        active: $('pf-active').checked
      });
    });

    $('categoryForm').addEventListener('submit', function (e) {
      e.preventDefault();
      api('/api/admin/shop/categories', {
        method: 'POST',
        body: { name: $('cf-name').value }
      }).then(function () {
        $('cf-name').value = '';
        $('cf-msg').className = 'msg ok';
        $('cf-msg').textContent = '分类已添加。';
        loadAdminCategories();
        loadShop();
      }).catch(function (err) {
        $('cf-msg').className = 'msg err';
        $('cf-msg').textContent = err.message;
      });
    });

    $('settingsForm').addEventListener('submit', function (e) {
      e.preventDefault();
      api('/api/admin/shop/settings', {
        method: 'PUT',
        body: {
          shopName: $('sf-shopName').value,
          announcement: $('sf-announcement').value,
          contact: $('sf-contact').value,
          paymentNote: $('sf-paymentNote').value,
          deliveryNote: $('sf-deliveryNote').value
        }
      }).then(function (s) {
        renderSettings(s);
        $('sf-msg').className = 'msg ok';
        $('sf-msg').textContent = '设置已保存。';
      }).catch(function (err) {
        $('sf-msg').className = 'msg err';
        $('sf-msg').textContent = err.message;
      });
    });
  }

  bindEvents();
  loadShop();
  loadMe().then(function () {
    if (location.pathname.indexOf('/admin') === 0 &&
        state.me && state.me.role === 'admin') {
      showAdmin();
    }
  });
})();
</script></body></html>`;



const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  const ip = clientIpKey(req);
  try {
    if (u.pathname === '/api/me' && req.method === 'GET') {
      const s = await getSession(req);
      if (!s) return send(res, { guest: true });
      return send(res, { account: s.account, name: s.name, role: 'admin' });
    }
    if (u.pathname === '/api/login' && req.method === 'POST') {
      if (tooManyLoginFails(ip)) return send(res, { error: '尝试次数太多，10 分钟后再试' }, 429);
      const b = await readBody(req);
      const account = String(b.account || b.name || '').trim().toLowerCase().slice(0, 120);
      const pass = String(b.pass || '');
      if (accountLocked(account)) return send(res, { error: '该账号尝试次数太多，已锁定 10 分钟后再试' }, 429);
      if (ADMIN_EMAIL && ADMIN_PASSWORD && account === ADMIN_EMAIL && safeEqual(pass, ADMIN_PASSWORD)) {
        clearLoginFails(ip, account);
        const sess = newAdminSession(b.remember === true);
        return send(res, { ...sess, account, name: '管理员', role: 'admin' });
      }
      recordLoginFail(ip);
      if (account) recordAccountFail(account);
      await new Promise((r) => setTimeout(r, 300));
      return send(res, { error: '账号或密码不对' }, 401);
    }
    if (u.pathname === '/api/logout' && req.method === 'POST') {
      const s = await getSession(req);
      if (s && s.nonce) {
        revokedNonces.set(s.nonce, s.exp);
        try { await persistRevoked(); } catch (e) { console.warn('[warn] revoked token persist failed'); }
      }
      return send(res, { ok: true });
    }
    // ---- 商城接口 ----
    if (u.pathname === '/api/shop/settings' && req.method === 'GET') {
      const { settings } = await loadShopSettings();
      return send(res, settings);
    }
    if (u.pathname === '/api/shop/categories' && req.method === 'GET') {
      const { data } = await loadShopCategories();
      return send(res, Array.isArray(data) ? data.filter((c) => typeof c === 'string') : []);
    }
    if (u.pathname === '/api/shop/orders/query' && req.method === 'POST') {
      if (shopOrderRateLimited(ip)) return send(res, { error: '查询太频繁，请稍后再试' }, 429);
      const b = await readBody(req);
      const orderNo = shopStr(b.orderNo, 40).toUpperCase();
      const contact = shopStr(b.contact, 120);
      if (!orderNo || !contact) return send(res, { error: '请填写订单号和下单联系方式' }, 400);
      await releaseExpiredOrders();
      const { data } = await loadShopOrders();
      const orders = Array.isArray(data) ? data : [];
      const o = orders.find((x) => x && String(x.orderNo || '').toUpperCase() === orderNo && String(x.contact || '').trim() === contact);
      recordShopOrderHit(ip);
      if (!o) return send(res, { error: '订单不存在，或联系方式与下单时不一致' }, 404);
      return send(res, { orderNo: o.orderNo, productName: o.productName, quantity: o.quantity, total: o.total, status: o.status, createdAt: o.createdAt });
    }
    if (u.pathname === '/api/shop/products' && req.method === 'GET') {
      await releaseExpiredOrders();
      const { data } = await loadShopProducts();
      const list = Array.isArray(data) ? data : [];
      return send(res, sortProducts(list.filter((p) => p && p.active === true)).map(publicProduct));
    }
    if (u.pathname === '/api/shop/orders' && req.method === 'POST') {
      if (shopOrderRateLimited(ip)) return send(res, { error: '下单太频繁，请稍后再试' }, 429);
      const b = await readBody(req);
      if (b.__tooLarge) return send(res, { error: '提交内容太长' }, 413);
      const productId = shopStr(b.productId, 80);
      const quantity = shopInt(b.quantity, 1, ORDER_MAX_QUANTITY);
      const customerName = shopStr(b.customerName, 40);
      const contact = shopStr(b.contact, 120);
      const note = shopStr(b.note, 300);
      const requestId = shopStr(b.requestId, 80);
      if (!productId) return send(res, { error: '请选择商品' }, 400);
      if (quantity === undefined) return send(res, { error: '单笔订单最多购买 ' + ORDER_MAX_QUANTITY + ' 张，数量必须是 1 到 ' + ORDER_MAX_QUANTITY + ' 的整数' }, 400);
      if (!customerName) return send(res, { error: '请填写联系人' }, 400);
      if (!contact) return send(res, { error: '请填写邮箱或联系方式' }, 400);
      await releaseExpiredOrders();
      const result = await withShopLock(() => shopRetry(async () => {
        const ordersFile = await loadShopOrders();
        const orders = Array.isArray(ordersFile.data) ? ordersFile.data : [];
        if (requestId) {
          const dup = orders.find((o) => o.requestId === requestId);
          if (dup) return { order: dup, duplicate: true };
        }
        const productsFile = await loadShopProducts();
        const products = Array.isArray(productsFile.data) ? productsFile.data : [];
        const p = products.find((x) => x && x.id === productId);
        if (!p || p.active !== true) { const e = new Error('商品不存在或已下架'); e.statusCode = 404; throw e; }
        if ((p.stock || 0) < quantity) { const e = new Error('库存不足，当前库存 ' + (p.stock || 0) + ' 张'); e.statusCode = 409; throw e; }
        const now = new Date().toISOString();
        const order = {
          id: 'o' + Date.now().toString(36) + crypto.randomBytes(4).toString('hex'),
          orderNo: 'S' + Date.now().toString(36).toUpperCase() + crypto.randomBytes(6).toString('hex').toUpperCase(),
          productId: p.id, productName: p.name, region: p.region || '', denomination: p.denomination || '',
          unitPrice: p.price, quantity, total: Math.round(p.price * quantity * 100) / 100,
          customerName, contact, note, requestId: requestId || '',
          status: 'pending_contact', stockDeducted: true,
          createdAt: now, updatedAt: now,
        };
        p.stock -= quantity;
        p.updatedAt = now;
        await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, products, productsFile.sha);
        try {
          orders.unshift(order);
          await saveShopFile('shop-orders.json', LOCAL_SHOP_ORDERS, orders, ordersFile.sha);
        } catch (e) {
          // 订单没存上则回滚库存，尽量保持两份数据一致
          try {
            const cur = await loadShopProducts();
            const curList = Array.isArray(cur.data) ? cur.data : [];
            const cp = curList.find((x) => x && x.id === productId);
            if (cp) { cp.stock = (cp.stock || 0) + quantity; await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, curList, cur.sha); }
          } catch (e2) {}
          throw e;
        }
        return { order };
      }));
      if (!result.duplicate) recordShopOrderHit(ip);
      const o = result.order;
      return send(res, { ok: true, id: o.id, orderNo: o.orderNo, productName: o.productName, quantity: o.quantity, total: o.total, status: o.status });
    }

    if (u.pathname === '/api/admin/shop/products' && req.method === 'GET') {
      if (!(await requireShopAdmin(req, res))) return;
      await releaseExpiredOrders();
      const { data } = await loadShopProducts();
      return send(res, sortProducts(Array.isArray(data) ? data : []));
    }
    if (u.pathname === '/api/admin/shop/products' && req.method === 'POST') {
      if (!(await requireShopAdmin(req, res))) return;
      const b = await readBody(req);
      const v = validateProductInput(b, null);
      if (v.error) return send(res, { error: v.error }, 400);
      const created = await withShopLock(() => shopRetry(async () => {
        const f = await loadShopProducts();
        const list = Array.isArray(f.data) ? f.data : [];
        list.push(v.product);
        await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, list, f.sha);
        return v.product;
      }));
      return send(res, created, 201);
    }
    const shopProductMatch = u.pathname.match(/^\/api\/admin\/shop\/products\/([^/]+)$/);
    if (shopProductMatch && (req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE')) {
      if (!(await requireShopAdmin(req, res))) return;
      const id = decodeURIComponent(shopProductMatch[1]);
      const b = req.method === 'DELETE' ? {} : await readBody(req);
      const out = await withShopLock(() => shopRetry(async () => {
        const f = await loadShopProducts();
        const list = Array.isArray(f.data) ? f.data : [];
        const idx = list.findIndex((x) => x && x.id === id);
        if (idx < 0) { const e = new Error('商品不存在'); e.statusCode = 404; throw e; }
        if (req.method === 'DELETE') {
          const [removed] = list.splice(idx, 1);
          await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, list, f.sha);
          return { ok: true, id: removed.id };
        }
        const v = validateProductInput(b, list[idx]);
        if (v.error) { const e = new Error(v.error); e.statusCode = 400; throw e; }
        list[idx] = v.product;
        await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, list, f.sha);
        return v.product;
      }));
      return send(res, out);
    }
    if (u.pathname === '/api/admin/shop/categories' && req.method === 'GET') {
      if (!(await requireShopAdmin(req, res))) return;
      const { data } = await loadShopCategories();
      return send(res, Array.isArray(data) ? data : []);
    }
    if (u.pathname === '/api/admin/shop/categories' && req.method === 'POST') {
      if (!(await requireShopAdmin(req, res))) return;
      const b = await readBody(req);
      const name = shopStr(b.name, 40);
      if (!name) return send(res, { error: '分类名称不能为空' }, 400);
      const out = await withShopLock(() => shopRetry(async () => {
        const f = await loadShopCategories();
        const list = Array.isArray(f.data) ? f.data : [];
        if (list.includes(name)) { const e = new Error('分类已存在'); e.statusCode = 409; throw e; }
        list.push(name);
        await saveShopFile('shop-categories.json', LOCAL_SHOP_CATEGORIES, list, f.sha);
        return list;
      }));
      return send(res, out, 201);
    }
    const shopCategoryMatch = u.pathname.match(/^\/api\/admin\/shop\/categories\/([^/]+)$/);
    if (shopCategoryMatch && (req.method === 'PUT' || req.method === 'DELETE')) {
      if (!(await requireShopAdmin(req, res))) return;
      const oldName = decodeURIComponent(shopCategoryMatch[1]);
      const b = req.method === 'DELETE' ? {} : await readBody(req);
      const newName = shopStr(b.name, 40);
      if (req.method === 'PUT' && !newName) return send(res, { error: '分类名称不能为空' }, 400);
      const out = await withShopLock(() => shopRetry(async () => {
        const f = await loadShopCategories();
        const list = Array.isArray(f.data) ? f.data : [];
        const idx = list.indexOf(oldName);
        if (idx < 0) { const e = new Error('分类不存在'); e.statusCode = 404; throw e; }
        const pf = await loadShopProducts();
        const products = Array.isArray(pf.data) ? pf.data : [];
        if (req.method === 'DELETE') {
          if (products.some((p) => p && p.category === oldName)) { const e = new Error('该分类下还有商品，先把商品改到其他分类再删除'); e.statusCode = 409; throw e; }
          list.splice(idx, 1);
        } else {
          if (newName !== oldName && list.includes(newName)) { const e = new Error('分类已存在'); e.statusCode = 409; throw e; }
          list[idx] = newName;
          let touched = false;
          for (const p of products) if (p && p.category === oldName) { p.category = newName; p.updatedAt = new Date().toISOString(); touched = true; }
          if (touched) await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, products, pf.sha);
        }
        await saveShopFile('shop-categories.json', LOCAL_SHOP_CATEGORIES, list, f.sha);
        return list;
      }));
      return send(res, out);
    }
    if (u.pathname === '/api/admin/shop/settings' && req.method === 'GET') {
      if (!(await requireShopAdmin(req, res))) return;
      const { settings } = await loadShopSettings();
      return send(res, settings);
    }
    if (u.pathname === '/api/admin/shop/settings' && (req.method === 'PUT' || req.method === 'POST')) {
      if (!(await requireShopAdmin(req, res))) return;
      const b = await readBody(req);
      const settings = {
        shopName: shopStr(b.shopName, 40) || SHOP_SETTINGS_DEFAULT.shopName,
        announcement: shopStr(b.announcement, 600),
        contact: shopStr(b.contact, 120) || '待店主填写',
        paymentNote: shopStr(b.paymentNote, 600) || '待店主填写',
        deliveryNote: shopStr(b.deliveryNote, 600) || '待店主填写',
      };
      await withShopLock(() => shopRetry(async () => {
        const f = await loadShopSettings();
        await saveShopFile('shop-settings.json', LOCAL_SHOP_SETTINGS, settings, f.sha);
      }));
      return send(res, settings);
    }
    if (u.pathname === '/api/admin/shop/orders' && req.method === 'GET') {
      if (!(await requireShopAdmin(req, res))) return;
      await releaseExpiredOrders();
      const { data } = await loadShopOrders();
      return send(res, Array.isArray(data) ? data : []);
    }
    const shopOrderMatch = u.pathname.match(/^\/api\/admin\/shop\/orders\/([^/]+)$/);
    if (shopOrderMatch && (req.method === 'PUT' || req.method === 'PATCH' || req.method === 'POST')) {
      if (!(await requireShopAdmin(req, res))) return;
      const id = decodeURIComponent(shopOrderMatch[1]);
      const b = await readBody(req);
      const status = shopStr(b.status, 40);
      if (!SHOP_ORDER_STATUSES.includes(status)) return send(res, { error: '订单状态不正确' }, 400);
      await releaseExpiredOrders();
      const out = await withShopLock(() => shopRetry(async () => {
        const ordersFile = await loadShopOrders();
        const orders = Array.isArray(ordersFile.data) ? ordersFile.data : [];
        const order = orders.find((o) => o && o.id === id);
        if (!order) { const e = new Error('订单不存在'); e.statusCode = 404; throw e; }
        const wasCancelled = order.status === 'cancelled';
        const willCancel = status === 'cancelled';
        if (wasCancelled !== willCancel) {
          // 取消时退回库存；从取消恢复时重新扣库存（不足则拒绝）
          const productsFile = await loadShopProducts();
          const products = Array.isArray(productsFile.data) ? productsFile.data : [];
          const p = products.find((x) => x && x.id === order.productId);
          if (willCancel && order.stockDeducted !== false) {
            if (p) {
              p.stock = (p.stock || 0) + order.quantity;
              p.updatedAt = new Date().toISOString();
              await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, products, productsFile.sha);
            }
            order.stockDeducted = false;
          } else if (!willCancel && order.stockDeducted === false) {
            if (!p || (p.stock || 0) < order.quantity) { const e = new Error('库存不足，不能恢复该订单'); e.statusCode = 409; throw e; }
            p.stock -= order.quantity;
            p.updatedAt = new Date().toISOString();
            order.stockDeducted = true;
            await saveShopFile('shop-products.json', LOCAL_SHOP_PRODUCTS, products, productsFile.sha);
          }
        }
        order.status = status;
        if (status === 'pending_contact' || status === 'pending_payment') order.expireBaseAt = new Date().toISOString();
        if (!willCancel) { delete order.cancelReason; delete order.expiredAt; }
        order.updatedAt = new Date().toISOString();
        await saveShopFile('shop-orders.json', LOCAL_SHOP_ORDERS, orders, ordersFile.sha);
        return order;
      }));
      return send(res, out);
    }


    if (u.pathname.startsWith('/api/')) return send(res, { error: '接口不存在' }, 404);
    if (u.pathname === '/' || u.pathname === '/shop' || u.pathname === '/shop/' || u.pathname === '/admin/shop') {
      res.writeHead(200, { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-cache' });
      return res.end(SHOP_HTML);
    }
    // 旧云站路径（/cloud、/workbench 等）一律不再提供
    res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
    return res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>页面不存在</title><body style="font-family:sans-serif;text-align:center;padding:60px 20px"><h1>页面不存在</h1><p><a href="/">返回商城首页</a></p></body></html>');
  } catch (e) {
    if (e && e.statusCode && e.statusCode >= 400 && e.statusCode < 500) return send(res, { error: e.message }, e.statusCode);
    send(res, { error: '服务器开小差了，稍后再试' }, 500);
  }
});
server.listen(PORT, () => console.log('shop listening on ' + PORT + (ADMIN_EMAIL ? ' (admin email configured)' : ' (ADMIN_EMAIL not set)')));
