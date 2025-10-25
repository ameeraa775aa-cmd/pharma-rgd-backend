// backend/index.js  (أعلى الملف)
import express from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import pool from './db.js';
import 'dotenv/config';
import db from "./db.js";

// ESM utils
import fs from 'fs';
import path from 'path';
import multer from 'multer';
import { fileURLToPath } from 'url';

// __filename / __dirname for ESM
const __filename = fileURLToPath(import.meta.url);
const __dirname  = path.dirname(__filename);

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';

app.use(cors());
app.use(express.json());
app.use((req, _res, next) => { console.log('> ', req.method, req.path); next(); });

// === Uploads (avatars) ===
const uploadBase = path.join(__dirname, 'uploads');     // backend/uploads
const avatarDir  = path.join(uploadBase, 'avatars');    // backend/uploads/avatars
fs.mkdirSync(avatarDir, { recursive: true });

// ملف الصورة: u{userId}-{timestamp}.{ext}
const avatarStorage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, avatarDir),
  filename: (req, file, cb) => {
    const ext = (path.extname(file.originalname || '') || '.jpg').toLowerCase();
    const safeExt = ext.length <= 5 ? ext : '.jpg';
    const userId = req.user?.id || 'anon';
    cb(null, `u${userId}-${Date.now()}${ext}`);  // <-- انتبه: template string صحيحة
  }
});

function imageFileFilter(_req, file, cb) {
  const ok = /image\/(jpe?g|png|webp|gif)$/i.test(file.mimetype);
  cb(ok ? null : new Error('bad image type'), ok);
}

const uploadAvatar = multer({
  storage: avatarStorage,
  fileFilter: imageFileFilter,
  limits: { fileSize: 3 * 1024 * 1024 } // 3MB
});

// قدّم الملفات الثابتة URL عام للصور
app.use('/uploads', express.static(uploadBase));

// simple request log
app.use((req, _res, next) => {
  console.log('> ', req.method, req.path);
  next();
});

/* ================= Helpers ================= */
async function q(sql, params = []) {
  const { rows } = await pool.query(sql, params);
  return rows;
}

function onlyAdmin(req, res, next) {
  if (normalizeRoleIncoming(req.user?.role) !== 'admin') {
    return res.status(403).json({ error: 'forbidden' });
  }
  next();
}

function isFKViolation(err) {
  return err && String(err.code) === '23503';
}

// إنشاء JWT
function signToken(user) {
  return jwt.sign(
    { id: user.id, username: user.username, role: mapRoleFromDb(user.role) },
    JWT_SECRET,
    { expiresIn: '12h' }
  );
}

function authRequired(req, res, next) {
  try {
    const hdr = req.headers.authorization || '';
    const token = hdr.startsWith('Bearer ') ? hdr.slice(7) : null;
    if (!token) return res.status(401).json({ error: 'no token' });

    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload; // { id, username, role }
    next();
  } catch {
    return res.status(401).json({ error: 'invalid token' });
  }
}

function toNullableDate(v) {
  if (v === undefined || v === null) return null;
  const s = String(v).trim();
  if (!s) return null;
  return s;
}

function canViewUser(current, targetUserId) {
  if (!current) return false;
  if (current.role === 'admin') return true;
  return current.id === Number(targetUserId);
}

function monthRange(year, month) {
  const from = new Date(Date.UTC(year, month - 1, 1, 0, 0, 0));
  const to   = new Date(Date.UTC(year, month, 1, 0, 0, 0)); // أول يوم من الشهر القادم
  return { from, to };
}

// Helpers: SKU
function makeSku(name = '') {
  const base = String(name).toLowerCase()
    .replace(/[^a-z0-9]+/g, '')   // فقط أحرف وأرقام
    .replace(/^[-_$/]+/, '')      // احذف الرموز من البداية
    .slice(0, 10);
  const stamp = Date.now().toString().slice(-6); // أرقام من الوقت
  return base + '-' + stamp;
}

async function ensureUniqueSku(sku) {
  let s = sku;
  let n = 1;
  // استخدم الدالة q بدلاً من dbQuery
  while (true) {
    const row = await q('SELECT 1 FROM products WHERE sku=$1 LIMIT 1', [s]);
    if (!row.length) return s;
    s = `${sku}-${n++}`;
  }
}

// ========== Role mapping ==========
function normalizeRoleIncoming(v) {
  const r = String(v || '').trim().toLowerCase();
  if (['medrep','med rep','rep','med','مندوب علمي','med_rep'].includes(r)) return 'med_rep';
  if (['salesrep','sales rep','sales','مندوب مبيعات','sales_rep'].includes(r)) return 'sales_rep';
  if (['admin','مدير'].includes(r)) return 'admin';
  return r;
}

function mapRoleToDb(r) {
  // نخزّن نفس القيم التي يقبلها الـ CHECK
  return normalizeRoleIncoming(r);
}

function mapRoleFromDb(r) {
  const rr = String(r || '').trim().toLowerCase();
  if (rr === 'admin' || rr === 'med_rep' || rr === 'sales_rep') return rr;
  return 'admin';
}

/* ================= RBAC ================= */
const PERM_ALIASES = {
  'products.manage': ['products.create', 'products.update', 'products.delete'],
  'customers.manage': ['customers.create', 'customers.update', 'customers.delete'],
};
const ROLE_PERMS = {
  admin: new Set(['*']),
  med_rep: new Set([
    'products.read', 'products.export',
    'customers.read',
    'orders.read', 'orders.create',
    'products.request', 'customers.request',
  ]),
  sales_rep: new Set([
    'products.read', 'products.export',
    'customers.read',
    'orders.read', 'orders.create',
    'products.request', 'customers.request',
  ]),
};
// --- قاعدة افتراضية (اختياري): تستخدم لو حبيت تبقي سلوك قديم كـ baseline
const DEFAULT_PERMS = {
  admin:   { '*': true },
  med_rep: { 'orders.create': true, 'reports.submit': true, 'products.read': true, 'customers.read': true },
  sales_rep:{ 'orders.create': true, 'reports.submit': true, 'products.read': true, 'customers.read': true },
};

// كاش بسيط في الذاكرة
const _permCache = new Map(); // role -> perms (object)
async function getRolePerms(role) {
  const r = String(role || '').toLowerCase();
  if (!r) return {};
  if (_permCache.has(r)) return _permCache.get(r);

  // اقرأ من DB
  const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [r]);
  const dbPerms = rows[0]?.perms || {};
  // ادمج مع الافتراضي (الأولوية لقاعدة البيانات)
  const merged = { ...(DEFAULT_PERMS[r] || {}), ...(dbPerms || {}) };
  _permCache.set(r, merged);
  return merged;
}
function invalidatePerms(role) {
  if (role) _permCache.delete(String(role).toLowerCase());
  else _permCache.clear();
}

// فاحص الصلاحيات
function userHasPerm(user, need) {
  if (!user?.role) return false;
  const set = ROLE_PERMS[user.role] || new Set();
  if (set.has('*')) return true;
  if (set.has(need)) return true;
  const exp = PERM_ALIASES[need];
  if (exp?.length) return exp.some(p => set.has(p));
  return false;
}

// ====== فحص الصلاحيات ======
function requirePerm(permKey) {
  return async (req, res, next) => {
    if (!req.user) return res.status(401).json({ error:'unauthenticated' });

    // جِب صلاحيات الدور من الجدول
    const role = String(req.user.role||'').toLowerCase();
    const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [role]);
    const perms = rows[0]?.perms || {};

    const allowed = perms['*'] === true || perms[permKey] === true || role === 'admin';
    if (!allowed) return res.status(403).json({ error:'forbidden' });

    next();
  };
}

function normAvailability(v) {
  const s = String(v ?? '').trim().toLowerCase();
  if (!s) return null;
  // إنكليزي
  if (['available', 'in stock', 'yes', 'true', '1'].includes(s)) return 'available';
  if (['unavailable', 'out of stock', 'no', 'false', '0'].includes(s)) return 'unavailable';
  if (['low', 'low_stock', 'low-stock', 'few', 'limited'].includes(s)) return 'low_stock';
  // عربي شائع
  if (['متوفر', 'موجود'].includes(s)) return 'available';
  if (['لا يوجد', 'غير متوفر', 'نفذ'].includes(s)) return 'unavailable';
  if (['قليل', 'كمية قليلة', 'على وشك النفاذ'].includes(s)) return 'low_stock';
  // أي قيمة غير معروفة -> null لتمرير الـ CHECK (أو بدّلها إلى 'available' إن تحب)
  return null;
}

// ================= Improved Notifications =================

// اقرأ تفضيلات المستخدم من جدول user_settings (لو عندك)
async function readUserPrefs(user_id) {
  try {
    const rows = await q(`SELECT prefs FROM user_settings WHERE user_id=$1`, [user_id]);
    return rows[0]?.prefs || {};
  } catch {
    return {};
  }
}

// Helper بسيط: يحوّل الوقت إلى دقائق لمقارنة DND
function timeToMin(hm) {
  const [h, m] = (hm || '00:00').split(':').map(Number);
  return h * 60 + (m || 0);
}

// تحقّق من وضع عدم الإزعاج
function isInDnd(nowHM, fromHM, toHM) {
  const now = timeToMin(nowHM);
  const from = timeToMin(fromHM);
  const to = timeToMin(toHM);
  if (from === to) return false; // تعطيل
  if (from < to) return now >= from && now < to; // نفس اليوم
  return now >= from || now < to; // يعبر منتصف الليل
}

/**
 * notifyWithPrefs
 * - تراعي إعدادات المستخدم (تفعيل الإشعارات، DND، نوع الإشعارات)
 * - category ممكن يكون: 'system', 'order', 'report', 'customer'
 */
async function notify(user_id, title, body, { category = 'system', target_type = null, target_id = null, target_url = null, meta = null } = {}) {
  // 1️⃣ جلب الإعدادات
  const prefs = await readUserPrefs(user_id);

  // 2️⃣ فحص ما إذا كانت الإشعارات مفعّلة
  if (String(prefs.pref_notif_master ?? '1') !== '1') {
    console.log(`⏹ إشعارات متوقفة للمستخدم ${user_id}`);
    return { skipped: true, reason: 'notif_off' };
  }

  // 3️⃣ فحص وضع عدم الإزعاج
  if (String(prefs.pref_dnd_enabled ?? '0') === '1') {
    const now = new Date();
    const hm = `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}`;
    const from = prefs.pref_dnd_from || '22:00';
    const to = prefs.pref_dnd_to || '07:00';
    if (isInDnd(hm, from, to)) {
      console.log(`🌙 DND مفعل للمستخدم ${user_id} من ${from} إلى ${to}`);
      return { skipped: true, reason: 'dnd' };
    }
  }

  // 4️⃣ إدخال الإشعار في قاعدة البيانات
  await q(
    `INSERT INTO notifications (user_id, title, body, is_read, target_type, target_id, target_url, meta)
     VALUES ($1,$2,$3,false,$4,$5,$6,$7)`,
    [user_id, title, body ?? null, target_type, target_id, target_url, meta]
  );

  console.log(`✅ إشعار مرسل إلى المستخدم ${user_id}: ${title}`);
  return { ok: true };
}

/* ================= Schema / Seed ================= */
async function seedUsers() {
  await q(`
    CREATE TABLE IF NOT EXISTS users(
      id SERIAL PRIMARY KEY,
      username TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('admin','med_rep','sales_rep')),
      email TEXT
    );
  `);
  const [{ n }] = await q(`SELECT COUNT(*)::int AS n FROM users;`);
  if (n === 0) {
    await q(`
      INSERT INTO users (username, password, role, email) VALUES
      ('admin',   '123456', 'admin',     'admin@example.com'),
      ('medrep',  '123456', 'med_rep',   'medrep@example.com'),
      ('salesrep','123456', 'sales_rep', 'salesrep@example.com')
      ON CONFLICT (username) DO NOTHING;
    `);
    console.log('✔ demo users: admin / medrep / salesrep (pass 123456)');
  }
}
async function ensureSchema() {
  await q(`
    CREATE TABLE IF NOT EXISTS customers(
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      phone TEXT,
      address TEXT,
      last_visit TIMESTAMP,
      visits_count INT NOT NULL DEFAULT 0,
      avg_rating NUMERIC(4,1) NOT NULL DEFAULT 0,
      rating_count INT NOT NULL DEFAULT 0
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS products(
      id SERIAL PRIMARY KEY,
      name TEXT NOT NULL,
      sku TEXT,
      unit TEXT,
      price NUMERIC(10,2),
      last_visit TIMESTAMP,
      visits_count INT NOT NULL DEFAULT 0,
      avg_rating NUMERIC(4,1) NOT NULL DEFAULT 0,
      rating_count INT NOT NULL DEFAULT 0
    );
  `);

await q(`
  ALTER TABLE products
    ADD COLUMN IF NOT EXISTS owner_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS active_ingredient TEXT,
    ADD COLUMN IF NOT EXISTS company TEXT,
    ADD COLUMN IF NOT EXISTS availability TEXT,  -- available / unavailable / low_stock ... (نص حر)
    ADD COLUMN IF NOT EXISTS hidden BOOLEAN NOT NULL DEFAULT false
`);
await q(`CREATE INDEX IF NOT EXISTS idx_products_owner ON products(owner_user_id)`);
await q(`CREATE INDEX IF NOT EXISTS idx_products_hidden ON products(hidden)`);

  await q(`
    CREATE TABLE IF NOT EXISTS approvals(
      id SERIAL PRIMARY KEY,
      kind TEXT NOT NULL CHECK (kind IN ('customer','product','order')),
      action TEXT NOT NULL CHECK (action IN ('add','update','delete','approve','reject')),
      payload JSONB NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      created_by INT REFERENCES users(id),
      reviewed_by INT REFERENCES users(id),
      note TEXT,
      created_at TIMESTAMP DEFAULT now(),
      reviewed_at TIMESTAMP
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS orders(
      id SERIAL PRIMARY KEY,
      customer_id INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE SET NULL,
      comment TEXT,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      approved_by INT REFERENCES users(id),
      approved_at TIMESTAMP,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS order_items(
      id SERIAL PRIMARY KEY,
      order_id INT NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
      product_id INT NOT NULL REFERENCES products(id),
      qty INT NOT NULL,
      bonus INT NOT NULL DEFAULT 0
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS customer_ratings(
      id SERIAL PRIMARY KEY,
      customer_id INT NOT NULL REFERENCES customers(id) ON DELETE CASCADE,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      score INT NOT NULL CHECK (score BETWEEN 1 AND 10),
      note TEXT,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS product_ratings(
      id SERIAL PRIMARY KEY,
      product_id INT NOT NULL REFERENCES products(id) ON DELETE CASCADE,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      score INT NOT NULL CHECK (score BETWEEN 1 AND 10),
      note TEXT,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  await q(`
    CREATE TABLE IF NOT EXISTS notifications (
      id SERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      title TEXT NOT NULL,
      body TEXT,
      is_read BOOLEAN DEFAULT false,
      target_type TEXT,
      target_id INT,
      target_url TEXT,
      meta JSONB,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  /* الأعمدة الإضافية للمستخدمين (لو مو موجودة) */
  await q(`
  ALTER TABLE users
    ADD COLUMN IF NOT EXISTS full_name  TEXT,
    ADD COLUMN IF NOT EXISTS phone      TEXT,
    ADD COLUMN IF NOT EXISTS region     TEXT,
    ADD COLUMN IF NOT EXISTS started_at DATE,
    ADD COLUMN IF NOT EXISTS active     BOOLEAN NOT NULL DEFAULT true
`);

  // تقارير اليوم + العناصر
  await q(`
    CREATE TABLE IF NOT EXISTS reports (
      id SERIAL PRIMARY KEY,
      user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      report_date DATE NOT NULL DEFAULT CURRENT_DATE,
      reply TEXT,
      replied_by INT REFERENCES users(id),
      replied_at TIMESTAMP,
      is_read BOOLEAN NOT NULL DEFAULT false,
      created_at TIMESTAMP DEFAULT now()
    );
  `);

  await q(`
  CREATE TABLE IF NOT EXISTS report_items (
    id SERIAL PRIMARY KEY,
    report_id INT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
    customer_id INT REFERENCES customers(id) ON DELETE SET NULL,
    product_id  INT REFERENCES products(id)  ON DELETE SET NULL,
    comment TEXT
  );
`);

await q(`
  DO $$
  BEGIN
    IF EXISTS (
      SELECT 1 FROM information_schema.table_constraints
      WHERE constraint_name = 'report_items_customer_id_fkey'
        AND table_name = 'report_items'
    ) THEN
      BEGIN
        ALTER TABLE report_items DROP CONSTRAINT IF EXISTS report_items_customer_id_fkey;
      EXCEPTION WHEN others THEN NULL;
      END;
    END IF;
    BEGIN
      ALTER TABLE report_items
        ADD CONSTRAINT report_items_customer_id_fkey
        FOREIGN KEY (customer_id) REFERENCES customers(id) ON DELETE SET NULL;
    EXCEPTION WHEN others THEN NULL;
    END;

    IF EXISTS (
      SELECT 1 FROM information_schema.table_constraints
      WHERE constraint_name = 'report_items_product_id_fkey'
        AND table_name = 'report_items'
    ) THEN
      BEGIN
        ALTER TABLE report_items DROP CONSTRAINT IF EXISTS report_items_product_id_fkey;
      EXCEPTION WHEN others THEN NULL;
      END;
    END IF;
    BEGIN
      ALTER TABLE report_items
        ADD CONSTRAINT report_items_product_id_fkey
        FOREIGN KEY (product_id) REFERENCES products(id) ON DELETE SET NULL;
    EXCEPTION WHEN others THEN NULL;
    END;
  END
  $$;
`);

// make sure "blocked" columns exist on customers
await q(`
  ALTER TABLE customers
    ADD COLUMN IF NOT EXISTS blocked BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMP,
    ADD COLUMN IF NOT EXISTS blocked_by INT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS block_reason TEXT
`);

await q(`
  ALTER TABLE customers
    ADD COLUMN IF NOT EXISTS owner_user_id INT REFERENCES users(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS specialty TEXT,
    ADD COLUMN IF NOT EXISTS loyalty   TEXT CHECK (loyalty IN ('Advocate','Loyal','Heavy user','Light user','Aware','Trialist')),
    ADD COLUMN IF NOT EXISTS class     TEXT  CHECK (class IN ('A','B','C','D'))
`);

await q(`
  CREATE TABLE IF NOT EXISTS user_monthly_targets (
    id SERIAL PRIMARY KEY,
    user_id INT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ym TEXT NOT NULL, -- بصيغة YYYY-MM
    orders_target  INT    NOT NULL DEFAULT 0,
    visits_target  INT    NOT NULL DEFAULT 0,
    reports_target INT    NOT NULL DEFAULT 0,
    sales_target   NUMERIC(14,2) NOT NULL DEFAULT 0,
    UNIQUE (user_id, ym)
  );
`);

// ربط العميل بمندوب مالك
await q(`
  ALTER TABLE customers
    ADD COLUMN IF NOT EXISTS owner_user_id INT REFERENCES users(id) ON DELETE SET NULL
`);
await q(`CREATE INDEX IF NOT EXISTS idx_customers_owner ON customers(owner_user_id)`);

await q(`CREATE INDEX IF NOT EXISTS idx_customers_blocked ON customers(blocked)`);

  await q(`CREATE INDEX IF NOT EXISTS idx_reports_user_date ON reports(user_id, report_date DESC);`);
}

await q(`
  ALTER TABLE users
    ADD COLUMN IF NOT EXISTS performance_rating INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS awards_count       INT NOT NULL DEFAULT 0
`);

await q(`
  ALTER TABLE users
    ADD COLUMN IF NOT EXISTS avatar_url TEXT
`);

await q(`
  CREATE TABLE IF NOT EXISTS user_settings (
    user_id INT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    prefs JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMP DEFAULT now()
  );
`);

await q(`
  CREATE TABLE IF NOT EXISTS role_permissions (
    role TEXT PRIMARY KEY CHECK (role IN ('admin','med_rep','sales_rep')),
    perms JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_by INT REFERENCES users(id) ON DELETE SET NULL,
    updated_at TIMESTAMP NOT NULL DEFAULT now()
  );
`)

// ===== Auth =====
app.post('/auth/login', async (req, res) => {
  const { username, password } = req.body || {};
  try {
    const rows = await q('SELECT * FROM users WHERE username=$1', [username]);
    if (!rows.length) return res.status(401).json({ error: 'invalid credentials' });

    const user = rows[0];

    if (user.active === false) {
      return res.status(403).json({ error: 'account inactive' });
    }

    const pwd = user.password || '';
    const ok = pwd.startsWith('$2')
      ? await bcrypt.compare(password, pwd)
      : password === pwd;

    if (!ok) return res.status(401).json({ error: 'invalid credentials' });

    const token = signToken(user);

    res.json({
      token,
      user: {
        id: user.id,
        username: user.username,
        role: mapRoleFromDb(user.role),
      },
    });
  } catch (e) {
    console.error('login error:', e);
    res.status(500).json({ error: 'server error' });
  }
});

// === Auth: who am I (3 aliases) ===
async function readCurrentUser(req, res) {
  try {
    const rows = await q(
      `SELECT id, username, role, active, full_name, phone, region, started_at, email
       FROM users WHERE id=$1`,
      [req.user.id]
    );
    if (!rows.length) return res.status(404).json({ error: 'not found' });
    const u = rows[0];
    u.role = mapRoleFromDb(u.role);
    res.json(u);
  } catch (e) {
    console.error('GET /auth/me error', e);
    res.status(500).json({ error: 'server error' });
  }
}

app.get('/auth/me', authRequired, readCurrentUser);
app.get('/me',      authRequired, readCurrentUser);
app.get('/profile', authRequired, readCurrentUser);


// POST /auth/change-password
app.post('/auth/change-password', authRequired, async (req, res) => {
  const { old_password, new_password } = req.body || {};
  if (!old_password || !new_password) return res.status(400).json({ error: 'missing fields' });

  const [u] = await q('SELECT id, password FROM users WHERE id=$1', [req.user.id]);
  if (!u) return res.status(404).json({ error: 'not found' });

  const ok = (u.password || '').startsWith('$2')
    ? await bcrypt.compare(old_password, u.password)
    : old_password === (u.password || '');

  if (!ok) return res.status(400).json({ error: 'old password wrong' });

  const hashed = await bcrypt.hash(new_password, 10);
  await q('UPDATE users SET password=$2 WHERE id=$1', [req.user.id, hashed]);

  res.json({ ok: true });
});

/* ================= Notifications ================= */
app.get('/notifications', authRequired, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit || '20', 10), 200);
  const onlyUnread = String(req.query.unread || '') === '1';
  const rows = await q(
    `SELECT id, title, body, is_read, created_at, target_type, target_id, target_url, meta
     FROM notifications
     WHERE user_id=$1 ${onlyUnread ? 'AND is_read=false' : ''}
     ORDER BY created_at DESC
     LIMIT $2`,
    [req.user.id, limit]
  );
  res.json(rows);
});

app.get('/notifications/count', authRequired, async (req, res) => {
  const [{ c }] = await q(`
    SELECT COUNT(*)::int AS c FROM notifications WHERE user_id=$1 AND is_read=false`,
    [req.user.id]
  );
  res.json({ count: c || 0 });
});

app.post('/notifications/:id/read', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  await q(`UPDATE notifications SET is_read=true WHERE id=$1 AND user_id=$2`, [id, req.user.id]);
  res.json({ ok: true });
});

app.post('/notifications/read-all', authRequired, async (req, res) => {
  await q(`UPDATE notifications SET is_read=true WHERE user_id=$1`, [req.user.id]);
  res.json({ ok: true });
});

/* ================= Customers ================= */
app.get('/customers/suggest', authRequired, async (req, res) => {
  const qstr = (req.query.q || '').toString().trim();
  if (!qstr) return res.json([]);

  const isAdmin = req.user.role === 'admin';
  const repId = isAdmin ? parseInt(req.query.rep_id || '0', 10) || 0 : req.user.id;

  const params = [`${qstr}%`];
  let where = 'WHERE c.name ILIKE $1';
  if (!isAdmin || repId) {
    params.push(repId || req.user.id);
    where += ` AND c.owner_user_id = $${params.length}`;
  }

  const rows = await q(`
    SELECT id, name FROM customers c ${where} ORDER BY name ASC LIMIT 10`,
    params
  );
  res.json(rows);
});

app.get('/customers', authRequired, async (req, res) => {
  const qstr = (req.query.q || '').toString().trim();
  const page = Math.max(parseInt(req.query.page || '1', 10), 1);
  const limit = Math.min(Math.max(parseInt(req.query.limit || '20', 10), 1), 100);
  const sort = (req.query.sort || '').toString().toLowerCase();
  const offset = (page - 1) * limit;

  const params = [];
  let where = 'WHERE 1=1';

  // فلترة حسب المندوب
  const isAdmin = req.user.role === 'admin';
  const repId = isAdmin ? parseInt(req.query.rep_id || '0', 10) || 0 : req.user.id;

  if (!isAdmin || repId) {           // المندوب دائمًا، والمدير إذا اختار rep_id
    params.push(repId || req.user.id);
    where += ` AND c.owner_user_id = $${params.length}`;
  }

  if (qstr) {
    params.push(`%${qstr}%`);
    where += ` AND c.name ILIKE $${params.length}`;
  }

  let orderBy = 'ORDER BY c.id DESC';
  if (sort === 'last_visit') orderBy = 'ORDER BY c.last_visit DESC NULLS LAST';
  else if (sort === 'rating') orderBy = 'ORDER BY c.avg_rating DESC NULLS LAST';
  else if (sort === 'name')   orderBy = 'ORDER BY c.name ASC';
  else if (sort === 'visits') orderBy = 'ORDER BY c.visits_count DESC';

  const rows = await q(
    `
    SELECT
      c.id, c.name, c.phone, c.address, c.last_visit, c.visits_count,
      c.avg_rating, c.rating_count,
      c.blocked, c.blocked_at, c.block_reason,
      c.specialty, c.owner_user_id
    FROM customers c
    ${where}
    ${orderBy}
    LIMIT $${params.length + 1} OFFSET $${params.length + 2}
    `,
    [...params, limit, offset]
  );

  res.json(rows);
});

app.get('/customers/export', authRequired, async (_req, res) => {
  const rows = await q(`
    SELECT id, name, phone, address,
           COALESCE(TO_CHAR(last_visit,'YYYY-MM-DD HH24:MI'),'') AS last_visit,
           visits_count, avg_rating, specialty
    FROM customers
    ORDER BY name ASC
  `);

  const header = 'id,name,phone,address,last_visit,visits_count,avg_rating,specialty';
  const body = rows
    .map(r => [
      r.id,
      `"${String(r.name || '').replace(/"/g, '""')}"`,
      `"${String(r.phone || '').replace(/"/g, '""')}"`,
      `"${String(r.address || '').replace(/"/g, '""')}"`,
      r.last_visit ?? '',
      r.visits_count ?? 0,
      r.avg_rating ?? 0,
      `"${String(r.specialty || '').replace(/"/g, '""')}"`
    ].join(','))
    .join('\n');

  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="customers.csv"');
  res.send([header, body].join('\n'));
});

app.post('/customers/:id/visits', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  await q(`UPDATE customers SET visits_count = visits_count + 1, last_visit = now() WHERE id=$1`, [id]);
  res.json({ ok: true });
});

app.post('/customers/:id/rate', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const score = Math.max(1, Math.min(parseInt(req.body.rating || req.body.score || 0, 10), 10));
  const note = (req.body.comment || req.body.note || '').trim() || null;
  await q(`INSERT INTO customer_ratings (customer_id,user_id,score,note) VALUES ($1,$2,$3,$4)`, [id, req.user.id, score, note]);
  const [{ avg, cnt }] = await q(`SELECT ROUND(AVG(score)::numeric,1) AS avg, COUNT(*)::int AS cnt FROM customer_ratings WHERE customer_id=$1`, [id]);
  await q(`UPDATE customers SET avg_rating=$1, rating_count=$2 WHERE id=$3`, [avg || 0, cnt || 0, id]);
  res.json({ ok: true });
});

// طلبات العملاء (إضافة/تعديل/حذف) + إشعار المديرين
app.post('/customers/request', authRequired, async (req, res) => {
  const { action, payload } = req.body || {};
  if (!['add','update','delete'].includes(action)) return res.status(400).json({ error: 'bad action' });
  if (!payload || typeof payload !== 'object') return res.status(400).json({ error: 'bad payload' });

  if (action === 'add') {
  const { name, phone, address, specialty, owner_user_id } = payload;
  const rows = await q(`
    INSERT INTO customers (name, phone, address, specialty, owner_user_id)
    VALUES ($1,$2,$3,$4,$5) RETURNING *`,
    [name, phone || null, address || null, specialty || null, owner_user_id || req.user.id]
  );
  res.json(rows[0]);
  } else if (action === 'update') {
    const { id, name, phone, address, owner_user_id = undefined, specialty = undefined, loyalty = undefined, class: klass = undefined } = payload;
    const rows = await q(
      `UPDATE customers
       SET name=COALESCE($2,name),
           phone=COALESCE($3,phone),
           address=COALESCE($4,address),
           owner_user_id=COALESCE($5,owner_user_id),
           specialty=COALESCE($6,specialty),
           loyalty=COALESCE($7,loyalty),
           class=COALESCE($8,class)
       WHERE id=$1
       RETURNING *`,
      [id, name ?? null, phone ?? null, address ?? null,
       owner_user_id === undefined ? null : owner_user_id,
       specialty === undefined ? null : specialty,
       loyalty === undefined ? null : loyalty,
       klass === undefined ? null : klass]
    );
    return res.json(rows[0]);
  } else if (action === 'delete') {
    try {
      await q(`DELETE FROM customers WHERE id=$1`, [payload.id]);
      return res.json({ ok: true });
    } catch (err) {
      if (isFKViolation(err)) {
        return res.status(400).json({ error: 'cannot delete customer: it is still referenced (e.g. report items)' });
      }
      throw err;
    }
  }
});

// Block a customer (no approval; notify admins)
app.post('/customers/:id/block', authRequired, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const reason = (req.body?.reason || '').toString().trim() || null;

    await q(
      `UPDATE customers
       SET blocked = true, blocked_at = now(), blocked_by = $2, block_reason = $3
       WHERE id = $1`,
      [id, req.user.id, reason]
    );

    // notify all admins
    const admins = await q(`SELECT id FROM users WHERE role='admin'`);
    if (admins.length) {
      const values = [];
      const args = [];
      admins.forEach((a, i) => {
        args.push(a.id, 'Customer blocked', `Customer #${id} was blocked by user #${req.user.id}${reason ? `: ${reason}` : ''}`);
        values.push(`($${args.length-2}, $${args.length-1}, $${args.length})`);
      });
      await q(
        `INSERT INTO notifications (user_id, title, body) VALUES ${values.join(',')}`,
        args
      );
    }

    return res.json({ ok: true });
  } catch (e) {
    console.error('block error', e);
    res.status(500).json({ error: 'failed to block' });
  }
});

// Unblock a customer
app.post('/customers/:id/unblock', authRequired, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);

    await q(
      `UPDATE customers
       SET blocked = false, blocked_at = NULL, blocked_by = NULL, block_reason = NULL
       WHERE id = $1`,
      [id]
    )

    // notify admin(s)
    const admins = await q(`SELECT id FROM users WHERE role='admin'`);
    if (admins.length) {
      const values = [];
      const args = [];
      admins.forEach((a) => {
        args.push(a.id, 'Customer unblocked', `Customer #${id} was unblocked by user #${req.user.id}`);
        values.push(`($${args.length-2}, $${args.length-1}, $${args.length})`);
      });
      await q(
        `INSERT INTO notifications (user_id, title, body) VALUES ${values.join(',')}`,
        args
      );
    }

    return res.json({ ok: true });
  } catch (e) {
    console.error('unblock error', e);
    res.status(500).json({ error: 'failed to unblock' });
  }
});

/* ================= Products ================= */

app.get('/products/suggest', authRequired, async (req, res) => {
  const qstr = (req.query.q || '').toString().trim();
  if (!qstr) return res.json([]);
  const rows = await q(`
    SELECT id, name, price
    FROM products
    WHERE name ILIKE $1
    ORDER BY name ASC
    LIMIT 10
  `, [`${qstr}%`]);
  res.json(rows);
});
app.get('/products', authRequired, async (req, res) => {
  const qstr = (req.query.q || '').toString().trim();
  const page = Math.max(parseInt(req.query.page || '1'), 1);
  const limit = Math.min(Math.max(parseInt(req.query.limit || '20'), 1), 100);
  const sort = (req.query.sort || '').toString().toLowerCase();
  const offset = (page - 1) * limit;

  // فلترة المندوب: الأدمن يشوف الكل أو rep_id محدد، المندوب يشوف مالته فقط
  const repId = req.user.role === 'admin'
    ? (req.query.rep_id ? parseInt(req.query.rep_id, 10) : null)
    : req.user.id;

  const params = [];
  let where = 'WHERE 1=1';
  if (qstr) { params.push(`%${qstr}%`); where += ` AND p.name ILIKE $${params.length}`; }
  if (repId) { params.push(repId); where += ` AND p.owner_user_id = $${params.length}`; }
  // أخفي المخفيين عن غير الأدمن
  if (req.user.role !== 'admin') where += ` AND p.hidden = false`;

  let orderBy = 'ORDER BY p.id DESC';
  if (sort === 'last_visit') orderBy = 'ORDER BY p.last_visit DESC NULLS LAST';
  else if (sort === 'rating') orderBy = 'ORDER BY p.avg_rating DESC NULLS LAST';
  else if (sort === 'name')   orderBy = 'ORDER BY p.name ASC';
  else if (sort === 'visits') orderBy = 'ORDER BY p.visits_count DESC'; // جديد

  const rows = await q(
    `
    SELECT 
      p.id, p.name, p.sku, p.unit, p.price, p.last_visit, p.visits_count,
      p.avg_rating, p.rating_count,
      p.owner_user_id, u.username AS owner_name,
      p.active_ingredient, p.company, p.availability, p.hidden
    FROM products p
    LEFT JOIN users u ON u.id = p.owner_user_id
    ${where}
    ${orderBy}
    LIMIT $${params.length + 1} OFFSET $${params.length + 2}
    `,
    [...params, limit, offset]
  );
  res.json(rows);
});

app.get('/products/export', authRequired, async (_req, res) => {
  const rows = await q(`
    SELECT id,name,sku,price,
           COALESCE(TO_CHAR(last_visit,'YYYY-MM-DD HH24:MI'),'') AS last_visit,
           visits_count, avg_rating
    FROM products ORDER BY id ASC
  `);
  const header = 'id,name,sku,price,last_visit,visits_count,avg_rating';
  const body = rows.map(r => [
    r.id,
    `"${String(r.name||'').replace(/"/g,'""')}"`,
    `"${String(r.sku||'').replace(/"/g,'""')}"`,
    r.price ?? '',
    r.last_visit ?? '',
    r.visits_count ?? 0,
    r.avg_rating ?? 0
  ].join(',')).join('\n');
  res.setHeader('Content-Type','text/csv; charset=utf-8');
  res.setHeader('Content-Disposition','attachment; filename="products.csv"');
  res.send([header, body].join('\n'));
});

app.post('/products/:id/visit', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  await q(`UPDATE products SET visits_count = visits_count + 1, last_visit = now() WHERE id=$1`, [id]);
  res.json({ ok: true });
});

app.post('/products/:id/rate', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const score = Math.max(1, Math.min(parseInt(req.body.rating || req.body.score || 0, 10), 10));
  const note = (req.body.comment || req.body.note || '').trim() || null;
  await q(`INSERT INTO product_ratings (product_id,user_id,score,note) VALUES ($1,$2,$3,$4)`, [id, req.user.id, score, note]);
  const [{ avg, cnt }] = await q(`SELECT ROUND(AVG(score)::numeric,1) AS avg, COUNT(*)::int AS cnt FROM product_ratings WHERE product_id=$1`, [id]);
  await q(`UPDATE products SET avg_rating=$1, rating_count=$2 WHERE id=$3`, [avg || 0, cnt || 0, id]);
  res.json({ ok: true });
});

app.post('/products/request', authRequired, async (req, res) => {
  const { action, payload } = req.body || {};
  if (!['add','update','delete'].includes(action))
    return res.status(400).json({ error: 'bad action' });
  if (!payload || typeof payload !== 'object')
    return res.status(400).json({ error: 'bad payload' });

  if (req.user.role !== 'admin') {
    // اربط الطلب بصاحب الحساب كمندوب مالك
    const payloadWithOwner = { ...payload, owner_user_id: req.user.id };

    const rows = await q(
      `INSERT INTO approvals (kind, action, payload, created_by)
       VALUES ('product',$1,$2,$3) RETURNING *`,
      [action, payloadWithOwner, req.user.id]
    );

    // إشعار المديرين بوجود طلب منتجات
    const admins = await q(`SELECT id FROM users WHERE role='admin'`);
    for (const a of admins) {
      await notify(
        a.id,
        'Product request',
        `${req.user.username} requested ${action} on product`,
        { target_type: 'approval', target_url: '/approvals',
          meta: { approval_id: rows[0].id, action, kind: 'product' } }
      );
    }
    return res.json({ ok: true, queued: true, approval: rows[0] });
  }

  // ===== فرع الأدمن (تنفيذ مباشر) =====
  if (action === 'add') {
    const { name, sku, unit, price, owner_user_id = null,
            active_ingredient = null, company = null,
            availability = null, hidden = false } = payload;
    const rows = await q(
      `INSERT INTO products
         (name, sku, unit, price, owner_user_id, active_ingredient, company, availability, hidden)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,COALESCE($9,false))
       RETURNING *`,
      [name || '', sku || null, unit || null, price ?? null,
       owner_user_id, active_ingredient, company, availability, hidden]
    );
    return res.json(rows[0]);
  }

  if (action === 'update') {
    const p = payload;
    const rows = await q(
      `UPDATE products SET
         name = COALESCE($2,name),
         sku  = COALESCE($3,sku),
         unit = COALESCE($4,unit),
         price= COALESCE($5,price),
         owner_user_id = COALESCE($6,owner_user_id),
         active_ingredient = COALESCE($7,active_ingredient),
         company = COALESCE($8,company),
         availability = COALESCE($9,availability),
         hidden = COALESCE($10,hidden)
       WHERE id = $1
       RETURNING *`,
      [p.id, p.name ?? null, p.sku ?? null, p.unit ?? null, p.price ?? null,
       p.owner_user_id ?? null, p.active_ingredient ?? null, p.company ?? null,
       p.availability ?? null, p.hidden]
    );
    return res.json(rows[0]);
  }

  if (action === 'delete') {
    try {
      await q('DELETE FROM products WHERE id=$1', [payload.id]);
      return res.json({ ok: true });
    } catch (err) {
      if (isFKViolation(err)) {
        return res.status(400).json({ error: 'cannot delete product: it is still used in orders' });
      }
      throw err;
    }
  }
});

app.post('/products/:id/hide', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  await q(`UPDATE products SET hidden = true WHERE id=$1`, [id]);
  res.json({ ok: true });
});
app.post('/products/:id/unhide', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  await q(`UPDATE products SET hidden = false WHERE id=$1`, [id]);
  res.json({ ok: true });
});

/* ================= Orders ================= */
app.post('/orders', authRequired, async (req, res) => {
  try {
    if (req.user.role === 'admin') {
      return res.status(403).json({ error: 'admins cannot create orders' });
    }

    const { customer_id, items = [], comment = '' } = req.body || {};
    if (!customer_id || !Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'bad payload: customer_id + items required' });
    }

    const [{ id: order_id }] = await q(
      `INSERT INTO orders (customer_id, user_id, comment, status)
       VALUES ($1,$2,$3,'pending') RETURNING id`,
      [customer_id, req.user.id, comment || null]
    );

    const vals = [];
    const args = [];
    items.forEach((it) => {
      const qty = Number(it.qty || 0);
      const bonus = Number(it.bonus || 0);
      if (!it.product_id || qty <= 0) return;
      args.push(order_id, it.product_id, qty, bonus);
      vals.push(`($${args.length-3},$${args.length-2},$${args.length-1},$${args.length})`);
    });
    if (!vals.length) return res.status(400).json({ error: 'no valid items' });
    await q(`INSERT INTO order_items (order_id,product_id,qty,bonus) VALUES ${vals.join(',')}`, args);

    await q(
      `INSERT INTO approvals (kind, action, payload, created_by)
       VALUES ('order','approve', jsonb_build_object('order_id', $1::int), $2)`,
      [order_id, req.user.id]
    );

    try {
      const adminRow = await q(`SELECT id FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1`);
      if (adminRow.length) {
        await notify(adminRow[0].id, 'New order pending', `Order #${order_id} submitted`, {
          target_type: 'approval',
          target_url: '/approvals',
          meta: { order_id }
        });
      }
    } catch (e) {
      console.log('notify admin failed (non-blocking):', e?.message || e);
    }

    res.json({ ok: true, order_id });
  } catch (e) {
    console.error('POST /orders error:', e);
    res.status(500).json({ error: 'failed to create order', detail: String(e?.message || e) });
  }
});

app.post('/orders/request', authRequired, async (req, res) => {
  try {
    if (req.user.role === 'admin') return res.status(403).json({ error: 'admins cannot request orders' });
    const { customer_id, items = [], comment = '' } = req.body || {};
    if (!customer_id || !Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'bad payload' });
    await q(
      `INSERT INTO approvals (kind, action, payload, created_by)
       VALUES ('order','add', $1, $2)`,
      [{ customer_id, items, comment }, req.user.id]
    );
    res.json({ ok: true, queued: true });
  } catch (e) {
    console.error('POST /orders/request error:', e);
    res.status(500).json({ error: 'failed to queue order request', detail: String(e?.message || e) });
  }
});

/* ============ Reports ============ */

// المندوب يرسل تقرير (ممكن أكثر من سطر)
app.post('/reports', authRequired, async (req, res) => {
  try {
    if (req.user.role === 'admin') {
      return res.status(403).json({ error: 'admins cannot submit reports' });
    }
    const { items = [], report_date = null } = req.body || {};
    if (!Array.isArray(items) || items.length === 0) {
      return res.status(400).json({ error: 'no items' });
    }

    const [{ id: report_id }] = await q(
      `INSERT INTO reports (user_id, report_date)
       VALUES ($1, COALESCE($2::date, CURRENT_DATE))
       RETURNING id`,
      [req.user.id, report_date]
    );

    const vals = [];
    const args = [];
    items.forEach((it) => {
      const customer_id = it.customer_id ? Number(it.customer_id) : null;
      const product_id  = it.product_id  ? Number(it.product_id)  : null;
      const comment     = (it.comment || '').trim() || null;
      if (!customer_id && !product_id && !comment) return;
      args.push(report_id, customer_id, product_id, comment);
      vals.push(`($${args.length-3},$${args.length-2},$${args.length-1},$${args.length})`);
    });
    if (!vals.length) return res.status(400).json({ error: 'no valid items' });

    await q(
      `INSERT INTO report_items (report_id, customer_id, product_id, comment)
       VALUES ${vals.join(',')}`,
      args
    );

    try {
      const adminRow = await q(`SELECT id FROM users WHERE role='admin' ORDER BY id ASC LIMIT 1`);
      if (adminRow.length) {
        await notify(
          adminRow[0].id,
          'New daily report',
          `New daily report from ${req.user.username}`,
          { target_type: 'report', target_url: '/(tabs)/reports' }
        );
      }
    } catch (e) {}

    res.json({ ok: true, report_id });
  } catch (e) {
    console.error('POST /reports error', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.get('/reports', authRequired, async (req, res) => {
  try {
    const isAdmin = req.user.role === 'admin';
    const user_id = isAdmin ? Number(req.query.user_id || 0) : req.user.id;
    if (!user_id) return res.status(400).json({ error: 'user_id required' });

    const rawDate = (req.query.date || '').toString().trim();
    const hasDate = !!rawDate;
    if (hasDate && !/^\d{4}-\d{2}-\d{2}$/.test(rawDate)) {
      return res.status(400).json({ error: 'bad date (use YYYY-MM-DD)' });
    }

    const args = [user_id];
    let where = `r.user_id=$1`;
    if (hasDate) { args.push(rawDate); where += ` AND r.report_date = $${args.length}::date`; }

    const heads = await q(
      `
      SELECT r.id, r.user_id, r.report_date, r.reply, r.replied_by, r.replied_at, r.is_read, r.created_at
      FROM reports r
      WHERE ${where}
      ORDER BY r.report_date DESC, r.id DESC
      `,
      args
    );

    const ids = heads.map(h => h.id);
    let items = [];
    if (ids.length) {
      items = await q(
        `
        SELECT i.id, i.report_id, i.customer_id, c.name AS customer_name,
               i.product_id, p.name AS product_name, i.comment
        FROM report_items i
        LEFT JOIN customers c ON c.id=i.customer_id
        LEFT JOIN products  p ON p.id=i.product_id
        WHERE i.report_id = ANY($1::int[])
        ORDER BY i.id ASC
        `,
        [ids]
      );
    }
    res.json({ rows: heads, items });
  } catch (e) {
    console.error('GET /reports error', e);
    res.status(500).json({ error: 'server error' });
  }
});

app.get('/reports/unread-counts', authRequired, onlyAdmin, async (_req, res) => {
  const rows = await q(
    `
    SELECT u.id AS user_id, u.username, COUNT(*)::int AS unread
    FROM users u
    JOIN reports r ON r.user_id=u.id
    WHERE u.role IN ('med_rep','sales_rep') AND r.is_read=false
    GROUP BY u.id, u.username
    ORDER BY u.username ASC
    `
  );
  res.json(rows);
});

app.post('/reports/:id/reply', authRequired, onlyAdmin, async (req, res) => {
  const id = Number(req.params.id) || 0;
  const reply = (req.body.reply || '').toString();
  const rows = await q(
    `UPDATE reports
     SET reply=$2, replied_by=$3, replied_at=now(), is_read=true
     WHERE id=$1
     RETURNING id, user_id`,
    [id, reply || null, req.user.id]
  );
  if (!rows.length) return res.status(404).json({ error: 'not found' });

  try {
    await notify(rows[0].user_id, 'Report reply', 'Your daily report has a reply', {
      target_type: 'report',
      target_url: '/(tabs)/reports'
    });
  } catch (_) {}
  res.json({ ok: true });
});

app.post('/reports/mark-read/:user_id', async (req, res) => {
  const { user_id } = req.params;
  try {
    await pool.query('UPDATE reports SET is_read = true WHERE user_id = $1', [user_id]);
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

app.get('/reports/users', authRequired, onlyAdmin, async (_req, res) => {
  const rows = await q(
    `
    SELECT 
      u.id AS user_id,
      u.username,
      COALESCE(COUNT(r.id), 0)::int   AS total,
      COALESCE(SUM(CASE WHEN r.is_read=false THEN 1 ELSE 0 END), 0)::int AS unread,
      MAX(r.report_date) AS last_report_date
    FROM users u
    LEFT JOIN reports r ON r.user_id = u.id
    WHERE u.role IN ('med_rep','sales_rep')
    GROUP BY u.id, u.username
    ORDER BY u.username ASC
    `
  );
  res.json(rows);
});

// ================= Approvals (admin only) =================

function parseYm(ym) {
  const m = /^(\d{4})-(\d{2})$/.exec(String(ym||'').trim());
  if (!m) return null;
  const year  = Number(m[1]);
  const month = Number(m[2]);
  if (month < 1 || month > 12) return null;
  return { year, month };
}
function monthBounds(ym) {
  // start: YYYY-MM-01 00:00:00  ..  end: أول يوم من الشهر التالي
  const p = parseYm(ym);
  if (!p) return null;
  const start = `${p.year}-${String(p.month).padStart(2,'0')}-01`;
  const nextMonth = p.month === 12 ? 1 : p.month + 1;
  const nextYear  = p.month === 12 ? p.year + 1 : p.year;
  const end = `${nextYear}-${String(nextMonth).padStart(2,'0')}-01`;
  return { start, end };
}
function currentYm() {
  const d = new Date();
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,'0');
  return `${y}-${m}`;
}

app.get('/approvals', authRequired, onlyAdmin, async (req, res) => {
  const { status = 'pending', kind, page = '1', limit = '20' } = req.query;
  const p = Math.max(parseInt(page), 1);
  const l = Math.min(Math.max(parseInt(limit), 1), 100);

  const args = [];
  const where = [];
  if (status) { args.push(status); where.push(`a.status=$${args.length}`); }
  if (kind)   { args.push(kind);   where.push(`a.kind=$${args.length}`); }
  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

  args.push(l, (p - 1) * l);

  const rows = await q(
    `
    SELECT a.*, u.username AS created_by_name, r.username AS reviewed_by_name
    FROM approvals a
    LEFT JOIN users u ON u.id = a.created_by
    LEFT JOIN users r ON r.id = a.reviewed_by
    ${whereSql}
    ORDER BY a.created_at DESC
    LIMIT $${args.length - 1} OFFSET $${args.length}
    `,
    args
  );
  res.json({ rows, page: p });
});

app.post('/approvals/:id/approve', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { note = null } = req.body || {};
  const rows = await q('SELECT * FROM approvals WHERE id=$1', [id]);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  const a = rows[0];
  if (a.status !== 'pending') return res.status(400).json({ error: 'already processed' });

  const p = a.payload || {};

  if (a.kind === 'customer') {
    if (a.action === 'add') {
      await q(
        'INSERT INTO customers (name, phone, address) VALUES ($1,$2,$3)',
        [p.name || '', p.phone || null, p.address || null]
      );
    } else if (a.action === 'update') {
      await q(
        'UPDATE customers SET name=COALESCE($1,name), phone=COALESCE($2,phone), address=COALESCE($3,address) WHERE id=$4',
        [p.name ?? null, p.phone ?? null, p.address ?? null, p.id]
      );
    } else if (a.action === 'delete') {
      try {
        await q('DELETE FROM customers WHERE id=$1', [p.id]);
      } catch (err) {
        if (isFKViolation(err)) {
          return res.status(400).json({ error: 'cannot delete customer: it is still referenced (e.g. report items)' });
        }
        throw err;
      }
    }

  } else if (a.kind === 'product') {
  if (a.action === 'add') {
    const name = (p.name || '').trim();
    if (!name) return res.status(400).json({ error: 'product name is required to approve' });

    // SKU نهائي
    const incomingSku = (p.sku || makeSku(name)).trim();
    const finalSku = await ensureUniqueSku(incomingSku);

    await q(
      `INSERT INTO products
         (name, sku, unit, price, owner_user_id, active_ingredient, company, availability, hidden)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8, COALESCE($9,false))`,
      [
        name,
        finalSku,
        p.unit || 'pcs',
        Number(p.price ?? 0),
        (p.owner_user_id ?? a.created_by) || null,
        p.active_ingredient || null,
        p.company || null,
        normAvailability(p.availability),
        p.hidden ?? false
      ]
    );

  } else if (a.action === 'update') {
    // تغيـير SKU (اختياري) مع ضمان التفرد
    let finalSku = undefined;
    if (typeof p.sku === 'string') {
      const trimmed = p.sku.trim();
      if (trimmed) finalSku = await ensureUniqueSku(trimmed);
    }

    await q(
      `UPDATE products SET
         name              = COALESCE($2,name),
         sku               = COALESCE($3,sku),
         unit              = COALESCE($4,unit),
         price             = COALESCE($5,price),
         owner_user_id     = COALESCE($6,owner_user_id),
         active_ingredient = COALESCE($7,active_ingredient),
         company           = COALESCE($8,company),
         availability      = COALESCE($9,availability),
         hidden            = COALESCE($10,hidden)
       WHERE id = $1`,
      [
        p.id,
        p.name ?? null,
        finalSku ?? null,
        p.unit ?? null,
        p.price ?? null,
        p.owner_user_id ?? null,
        p.active_ingredient ?? null,
        p.company ?? null,
        normAvailability(p.availability),
        p.hidden
      ]
    );

  } else if (a.action === 'delete') {
    try {
      await q('DELETE FROM products WHERE id=$1', [p.id]);
    } catch (err) {
      if (isFKViolation(err)) {
        await q(
          'UPDATE approvals SET status=$1, reviewed_by=$2, reviewed_at=now(), note=$3 WHERE id=$4',
          ['rejected', req.user.id, 'cannot delete product: it is still used in orders', id]
        );
        if (a.created_by) {
          await notify(
            a.created_by,
            'Product request rejected',
            `Your delete on product #${p.id} was rejected: it is still used in orders.`,
            { target_type: 'approval', target_id: a.id, target_url: '/approvals' }
          );
        }
        return res.status(400).json({ error: 'cannot delete product: it is still used in orders' });
      }
      throw err;
    }
  }

  } else if (a.kind === 'order') {
    await q(
      'UPDATE orders SET status=$1, approved_by=$2, approved_at=now() WHERE id=$3',
      ['approved', req.user.id, p.order_id]
    );
    const [{ user_id: created_by_user_id }] = await q(
      'SELECT user_id FROM orders WHERE id=$1',
      [p.order_id]
    );
    await notify(
      created_by_user_id,
      'Order update',
     ` Order #${p.order_id} approved`,
      { target_type: 'order', target_id: p.order_id, target_url: `/orders/${p.order_id}` }
    );
  }

  // تأشير الموافقة + إشعار صاحب الطلب
  await q(
    'UPDATE approvals SET status=$1, reviewed_by=$2, reviewed_at=now(), note=COALESCE($3,note) WHERE id=$4',
    ['approved', req.user.id, note, id]
  );

  if (a.created_by) {
    await notify(
      a.created_by,
      `${a.kind} request approved`,
      `${a.action} on ${a.kind} has been approved`,
      { target_type: 'approval', target_id: a.id, target_url: '/approvals' }
    );
  }

  res.json({ ok: true });
});

app.post('/approvals/:id/reject', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { note = null } = req.body || {};
  const rows = await q('SELECT * FROM approvals WHERE id=$1', [id]);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  const a = rows[0];
  if (a.status !== 'pending') return res.status(400).json({ error: 'already processed' });

  const p = a.payload;

  if (a.kind === 'order') {
    await q(
      'UPDATE orders SET status=$1, approved_by=$2, approved_at=now() WHERE id=$3',
      ['rejected', req.user.id, p.order_id]
    );
    const [{ user_id: created_by_user_id }] = await q('SELECT user_id FROM orders WHERE id=$1', [p.order_id]);
    await notify(created_by_user_id, 'Order update', `Order #${p.order_id} rejected`, {
      target_type: 'order',
      target_id: p.order_id,
      target_url: `/orders/${p.order_id}`,
    });
  }

  await q(
    'UPDATE approvals SET status=$1, reviewed_by=$2, reviewed_at=now(), note=COALESCE($3,note) WHERE id=$4',
    ['rejected', req.user.id, note, id]
  );

  // ⭐ إشعار لصاحب الطلب بعد الرفض (مع الملاحظة إن وجدت)
  if (a.created_by) {
    await notify(
      a.created_by,
      `${a.kind} request rejected`,
      `Your ${a.action} on ${a.kind} was rejected${note ? `: ${note}` : ''}`,
      { target_type: 'approval', target_id: a.id, target_url: '/approvals' }
    );
  }

  res.json({ ok: true });
});

/* ================= My Orders (for current user) ================= */
app.get('/my-orders', authRequired, requirePerm('orders.read'), async (req, res) => {
  try {
    const { status = 'all' } = req.query;
    const params = [req.user.id];
    let where = 'o.user_id = $1';
    if (status && status !== 'all') {
      params.push(status);
      where += ` AND o.status = $${params.length}`;
    }

    const rows = await q(
      `
      SELECT
        o.id,
        c.name AS customer_name,
        COALESCE((
          SELECT SUM(oi.qty * COALESCE(p.price,0))
          FROM order_items oi
          JOIN products p ON p.id = oi.product_id
          WHERE oi.order_id = o.id
        ), 0) AS total,
        o.status,
        o.created_at
      FROM orders o
      JOIN customers c ON c.id = o.customer_id
      WHERE ${where}
      ORDER BY o.created_at DESC
      LIMIT 200
      `,
      params
    );
    res.json(rows);
  } catch (e) {
    console.error('GET /my-orders error:', e);
    res.status(500).json({ error: 'failed to load my orders' });
  }
});

/* ================= Orders (admin list) ================= */
app.get('/orders', authRequired, onlyAdmin, async (req, res) => {
  try {
    const { user_id, status = 'all', q: qstr = '' } = req.query;

    const params = [];
    const where = [];

    if (user_id) {
      params.push(parseInt(user_id, 10));
      where.push(`o.user_id = $${params.length}`);
    }

    if (status && status !== 'all') {
      params.push(String(status));
      where.push(`o.status = $${params.length}`);
    }

    if (qstr) {
      params.push(`%${String(qstr).trim()}%`);
      where.push(`(c.name ILIKE $${params.length} OR CAST(o.id AS TEXT) ILIKE $${params.length})`);
    }

    const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';

    const rows = await q(
      `
      SELECT
        o.id,
        c.name AS customer_name,
        COALESCE((
          SELECT SUM(oi.qty * COALESCE(p.price,0))
          FROM order_items oi
          JOIN products p ON p.id = oi.product_id
          WHERE oi.order_id = o.id
        ), 0) AS total,
        o.status,
        o.created_at,
        u.id   AS user_id,
        u.username AS user_name
      FROM orders o
      JOIN customers c ON c.id = o.customer_id
      LEFT JOIN users u ON u.id = o.user_id
      ${whereSql}
      ORDER BY o.created_at DESC
      LIMIT 500
      `,
      params
    );

    res.json(rows);
  } catch (e) {
    console.error('GET /orders error:', e);
    res.status(500).json({ error: 'failed to load orders' });
  }
});

app.get('/orders/:id', authRequired, async (req, res) => {
  try {
    const id = Number(req.params.id) || 0;
    if (!id) return res.status(400).json({ error: 'bad id' });

    const headRows = await q(
      `
      SELECT
        o.id,
        o.customer_id,
        c.name AS customer_name,
        o.user_id,
        u.username AS user_name,
        o.status,
        o.comment,
        o.created_at
      FROM orders o
      JOIN customers c ON c.id = o.customer_id
      LEFT JOIN users u ON u.id = o.user_id
      WHERE o.id = $1
      `,
      [id]
    );
    if (headRows.length === 0) return res.status(404).json({ error: 'order not found' });

    const itemRows = await q(
      `
      SELECT oi.product_id, p.name AS product_name, oi.qty, COALESCE(oi.bonus, 0) AS bonus, COALESCE(p.price,0) AS price
      FROM order_items oi
      JOIN products p ON p.id = oi.product_id
      WHERE oi.order_id = $1
      ORDER BY oi.id ASC
      `,
      [id]
    );

    const [{ total }] = await q(
      `
      SELECT COALESCE(SUM(oi.qty * COALESCE(p.price,0)),0)::numeric AS total
      FROM order_items oi
      JOIN products p ON p.id = oi.product_id
      WHERE oi.order_id = $1
      `,
      [id]
    );

    res.json({ ...headRows[0], total: Number(total || 0), items: itemRows });
  } catch (e) {
    console.error('GET /orders/:id error', e);
    res.status(500).json({ error: 'failed to load order detail' });
  }
});

/* ================= Users (admin only) ================= */

// تأكد أن هذه المساعدات موجودة عندك أو استبدلها بما لديك
// normalizeRoleIncoming, mapRoleToDb, mapRoleFromDb, q, notify, authRequired, onlyAdmin

// --- ضمان أعمدة إضافية على users ---
await q(`
  ALTER TABLE users
  ADD COLUMN IF NOT EXISTS awards_count      INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS target_orders     INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS target_visits     INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS target_reports    INT NOT NULL DEFAULT 0,
  ADD COLUMN IF NOT EXISTS target_sales      NUMERIC NOT NULL DEFAULT 0
`);

app.get('/users/suggest', authRequired, onlyAdmin, async (req, res) => {
  const qstr = String(req.query.q || '').trim();
  if (!qstr) return res.json([]);
  const rows = await q(
    `SELECT id, username, role, active, full_name, phone, region, started_at, email
     FROM users
     WHERE username ILIKE $1 OR COALESCE(full_name,'') ILIKE $1
     ORDER BY username ASC
     LIMIT 10`,
    [`${qstr}%`]
  );
  res.json(rows);
});

app.get('/users', authRequired, onlyAdmin, async (req, res) => {
  const qstr = String(req.query.q || '').trim();
  const role = String(req.query.role || '').trim().toLowerCase();
  const active = req.query.active;

  const params = [];
  const where = [];
  if (qstr) {
    params.push(`%${qstr}%`);
    where.push(`(u.username ILIKE $${params.length} OR COALESCE(u.full_name,'') ILIKE $${params.length})`);
  }
  if (role && ['admin','med_rep','sales_rep'].includes(role)) {
    params.push(role);
    where.push(`u.role = $${params.length}`);
  }
  if (active === '1' || active === '0') {
    params.push(active === '1');
    where.push(`u.active = $${params.length}`);
  }

  const whereSql = where.length ? `WHERE ${where.join(' AND ')}` : '';
  const rows = await q(
    `
    SELECT id, username, role, active, full_name, phone, region, started_at, email,
           target_orders, target_visits, target_reports, target_sales,
           performance_rating, awards_count
    FROM users u
    ${whereSql}
    ORDER BY id DESC
    `,
    params
  );
  res.json(rows);
});

app.get('/users/:id', authRequired, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    const rows = await q('SELECT * FROM users WHERE id=$1', [id]);
    if (!rows.length) return res.status(404).json({ error: 'User not found' });
    res.json(rows[0]);
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/users', authRequired, onlyAdmin, async (req, res) => {
  try {
    let {
      username,
      password = '123456',
      role,
      full_name = null,
      phone = null,
      region = null,
      started_at = null,
      email = null,
      active = true,
    } = req.body || {};

    if (!username || !role) {
      return res.status(400).json({ error: 'username & role required' });
    }

    const normalized = normalizeRoleIncoming(role);
    if (!['admin','med_rep','sales_rep'].includes(normalized)) {
      return res.status(400).json({ error: "role must be 'admin' | 'med_rep' | 'sales_rep'" });
    }
    const dbRole = mapRoleToDb(normalized);

    if (typeof started_at === 'string' && !started_at.trim()) started_at = null;
    if (typeof email === 'string' && !email.trim()) email = null;

    const rows = await q(
      `INSERT INTO users (username, password, role, full_name, phone, region, started_at, email, active)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
       RETURNING id, username, role, active, full_name, phone, region, started_at, email`,
      [username, password, dbRole, full_name, phone, region, started_at, email, !!active]
    );

    const row = rows[0];
    row.role = mapRoleFromDb(row.role);
    res.json(row);
  } catch (err) {
    const code = String(err?.code || '');
    const detail = String(err?.detail || '');

    if (code === '23505') {
      if (/username/i.test(detail)) return res.status(400).json({ error: 'username already exists' });
      if (/email/i.test(detail))    return res.status(400).json({ error: 'email already exists' });
      return res.status(400).json({ error: 'duplicate value' });
    }
    if (String(err?.message || '').includes('users_role_check')) {
      return res.status(400).json({ error: "role must be 'admin' | 'med_rep' | 'sales_rep'" });
    }
    console.error('POST /users error:', err);
    res.status(500).json({ error: 'server error' });
  }
});

app.patch('/users/:id', authRequired, onlyAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    let { username, password, role, full_name, phone, region, started_at, email, active } = req.body || {};

    let safeRole = null;
    if (role != null) {
      const normalized = normalizeRoleIncoming(role);
      if (!['admin','med_rep','sales_rep'].includes(normalized)) {
        return res.status(400).json({ error: "bad role (use 'admin' | 'med_rep' | 'sales_rep')" });
      }
      safeRole = mapRoleToDb(normalized);
    }

    if (typeof started_at === 'string' && !started_at.trim()) started_at = null;
    if (typeof email === 'string' && !email.trim()) email = null;

    const rows = await q(
      `UPDATE users SET
         username   = COALESCE($2, username),
         password   = COALESCE($3, password),
         role       = COALESCE($4, role),
         full_name  = COALESCE($5, full_name),
         phone      = COALESCE($6, phone),
         region     = COALESCE($7, region),
         started_at = COALESCE(NULLIF($8::text,'')::date, started_at),
         email      = COALESCE($9, email),
         active     = COALESCE($10, active)
       WHERE id = $1
       RETURNING id, username, role, active, full_name, phone, region, started_at, email`,
      [
        id,
        username ?? null,
        password ?? null,
        safeRole,
        full_name ?? null,
        phone ?? null,
        region ?? null,
        started_at ?? null,
        email ?? null,
        active === undefined ? null : !!active,
      ]
    );

    if (!rows.length) return res.status(404).json({ error: 'not found' });

    const row = rows[0];
    row.role = mapRoleFromDb(row.role);
    res.json(row);
  } catch (err) {
    const code = String(err?.code || '');
    const detail = String(err?.detail || '');

    if (code === '23505') {
      if (/username/i.test(detail)) return res.status(400).json({ error: 'username already exists' });
      if (/email/i.test(detail))    return res.status(400).json({ error: 'email already exists' });
      return res.status(400).json({ error: 'duplicate value' });
    }
    const msg = String(err?.message || err);
    if (msg.includes('users_role_check')) {
      return res.status(400).json({ error: "role must be 'admin' | 'med_rep' | 'sales_rep'" });
    }
    if (msg.includes('DateTimeParseError')) {
      return res.status(400).json({ error: 'invalid started_at date (use YYYY-MM-DD)' });
    }
    console.error('PATCH /users/:id error:', err);
    res.status(500).json({ error: 'server error' });
  }
});

app.post('/users/:id/activate', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const rows = await q(`UPDATE users SET active=true WHERE id=$1 RETURNING id, active`, [id]);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

app.post('/users/:id/deactivate', authRequired, onlyAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const rows = await q(`UPDATE users SET active=false WHERE id=$1 RETURNING id, active`, [id]);
  if (!rows.length) return res.status(404).json({ error: 'not found' });
  res.json(rows[0]);
});

app.delete('/users/:id', authRequired, onlyAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q(`DELETE FROM users WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch (err) {
    if (isFKViolation(err)) {
      return res.status(400).json({ error: 'cannot delete user: user is referenced by other data' });
    }
    console.error('DELETE /users/:id error:', err);
    res.status(500).json({ error: 'server error' });
  }
});

app.get('/users/reps', authRequired, onlyAdmin, async (_req, res) => {
  const rows = await q(`
    SELECT id, username, COALESCE(full_name, username) AS name, role
    FROM users
    WHERE role IN ('med_rep','sales_rep') AND active = true
    ORDER BY username ASC
  `);
  res.json(rows);
});

// ===== إحصائيات الملف (شهر حالي) =====
app.get('/users/:id/stats', authRequired, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);

    const monthStart = `date_trunc('month', now())`;
    const monthEnd   = `date_trunc('month', now()) + interval '1 month'`;

    // بطاقة سريعة
    const [quick] = await q(
      `
      SELECT
        COUNT(DISTINCT o.id) AS orders_count,
        COUNT(DISTINCT v.id) AS visits_count,
        COUNT(DISTINCT rp.id) AS reports_count,
        COALESCE(SUM(oi.qty * COALESCE(oi.unit_price, p.price, 0)), 0) AS sales_amount
      FROM users u
      LEFT JOIN orders o
        ON o.user_id = u.id
       AND o.created_at >= ${monthStart} AND o.created_at < ${monthEnd}
       AND (o.status IS NULL OR o.status <> 'cancelled')
      LEFT JOIN order_items oi ON oi.order_id = o.id
      LEFT JOIN products     p  ON p.id       = oi.product_id
      LEFT JOIN visits       v  ON v.user_id  = u.id
       AND v.created_at >= ${monthStart} AND v.created_at < ${monthEnd}
      LEFT JOIN reports      rp ON rp.user_id = u.id
       AND rp.created_at >= ${monthStart} AND rp.created_at < ${monthEnd}
      WHERE u.id = $1
      `,
      [id]
    );

    // توزيع الطلبيات حسب المنتج
    const ordersByProduct = await q(
      `
      SELECT
        p.id, p.name, COALESCE(SUM(oi.qty), 0) AS qty
      FROM orders o
      JOIN order_items oi ON oi.order_id = o.id
      JOIN products     p  ON p.id       = oi.product_id
      WHERE o.user_id = $1
        AND o.created_at >= ${monthStart} AND o.created_at < ${monthEnd}
        AND (o.status IS NULL OR o.status <> 'cancelled')
      GROUP BY p.id, p.name
      ORDER BY qty DESC
      LIMIT 12
      `,
      [id]
    );

    // زيارات آخر 12 شهر
    const monthlyVisits = await q(
      `
      SELECT
        to_char(date_trunc('month', v.created_at), 'YYYY-MM') AS ym,
        COUNT(*)::int                                        AS visits
      FROM visits v
      WHERE v.user_id = $1
        AND v.created_at >= (date_trunc('month', now()) - interval '11 months')
      GROUP BY 1
      ORDER BY 1
      `,
      [id]
    );

    // بيانات المستخدم + الأهداف
    const [user] = await q(
      `
      SELECT id, username, role, full_name, email, phone, region, started_at,
             performance_rating, awards_count, active,
             target_orders, target_visits, target_reports, target_sales
      FROM users WHERE id=$1
      `,
      [id]
    );

    res.set('Cache-Control','no-store');
    res.json({
      user,
      quick: {
        orders_count : Number(quick?.orders_count  || 0),
        visits_count : Number(quick?.visits_count  || 0),
        reports_count: Number(quick?.reports_count || 0),
        sales_amount : Number(quick?.sales_amount  || 0),
      },
      ordersByProduct,
      monthlyVisits,
    });
  } catch (e) {
    console.error('GET /users/:id/stats error', e);
    res.status(500).json({ error: 'server error' });
  }
});

// === تحديث تقييم + جوائز (مدير فقط) ===
app.post('/users/:id/rating', authRequired, onlyAdmin, async (req, res) => {
  try {
    const uid = parseInt(req.params.id, 10);
    let rating = parseInt(req.body?.rating ?? 0, 10);
    let awards = parseInt(req.body?.awards_count ?? 0, 10);

    if (!Number.isFinite(rating)) rating = 0;
    if (!Number.isFinite(awards)) awards = 0;
    rating = Math.max(0, Math.min(rating, 10));
    awards = Math.max(0, awards);

    const rows = await q(
      `UPDATE users
       SET performance_rating=$2, awards_count=$3
       WHERE id=$1
       RETURNING id, performance_rating, awards_count`,
      [uid, rating, awards]
    );
    if (!rows.length) return res.status(404).json({ error: 'user not found' });

    try {
      await notify(uid, 'Profile update',
        `Your manager updated your rating to ${rating}/10 and awards to ${awards}.`,
        { target_type: 'user', target_id: uid, target_url: '/(menu)/account' }
      );
    } catch (_) {}

    res.json({ ok: true, user: rows[0] });
  } catch (e) {
    console.error('POST /users/:id/rating error', e);
    res.status(500).json({ error: 'server error' });
  }
});

// === حفظ الأهداف الشهرية (مدير فقط) — يدعم كل الأسماء ===
app.post('/users/:id/targets', authRequired, onlyAdmin, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);

    // تطبيع الأسماء القادمة من الواجهة (أي صيغة)
    const b = req.body || {};
    const pick = (...keys) => keys.map(k => b[k]).find(v => v !== undefined);

    const toInt = v => Math.max(0, parseInt(String(v ?? '0'), 10) || 0);
    const toNum = v => {
      const n = Number(String(v ?? '0').replace(/[^\d.-]/g,'')) || 0;
      return Math.max(0, n);
    };

    const orders  = toInt(pick('target_orders','orders','orders_target'));
    const visits  = toInt(pick('target_visits','visits','visits_target'));
    const reports = toInt(pick('target_reports','reports','reports_target'));
    const sales   = toNum(pick('target_sales','sales','revenue_target'));

    const rows = await q(
      `UPDATE users SET
         target_orders=$2,
         target_visits=$3,
         target_reports=$4,
         target_sales=$5
       WHERE id=$1
       RETURNING target_orders, target_visits, target_reports, target_sales`,
      [id, orders, visits, reports, sales]
    );

    if (!rows.length) return res.status(404).json({ error: 'user not found' });

    try {
      await notify(id, 'Targets updated', `Your monthly targets were updated by admin.`, {
        target_type: 'profile',
        target_id: id,
        target_url: '/(menu)/account',
      });
    } catch(_) {}

    res.set('Cache-Control','no-store');
    res.json({ ok: true, targets: rows[0] });
  } catch (e) {
    console.error('POST /users/:id/targets error', e);
    res.status(500).json({ error: 'server error' });
  }
});

// === ملخّص شهر محدد (يُستخدم في شاشة account) ===
app.get('/users/:id/summary', authRequired, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const ym = String(req.query.ym || '').slice(0, 7);

  try {
    const user = (await q('SELECT * FROM users WHERE id=$1', [id]))[0];
    if (!user) return res.status(404).json({ error: 'user not found' });

    const [orders, visits, reports] = await Promise.all([
      q(`SELECT COUNT(*)::int AS c FROM orders  WHERE user_id=$1 AND to_char(created_at,'YYYY-MM')=$2`, [id, ym]),
      q(`SELECT COUNT(*)::int AS c FROM visits  WHERE user_id=$1 AND to_char(created_at,'YYYY-MM')=$2`, [id, ym]),
      q(`SELECT COUNT(*)::int AS c FROM reports WHERE user_id=$1 AND to_char(created_at,'YYYY-MM')=$2`, [id, ym]),
    ]);

    // مبيعات: أعمدة محتملة أو من order_items
    let salesValue = 0;
    const cols = await q(
      `SELECT column_name
       FROM information_schema.columns
       WHERE table_name='orders'
         AND column_name IN ('total_amount','amount','total','grand_total')
       ORDER BY
         CASE column_name
           WHEN 'total_amount' THEN 1
           WHEN 'amount'       THEN 2
           WHEN 'total'        THEN 3
           WHEN 'grand_total'  THEN 4
           ELSE 5
         END`
    );

    if (cols.length > 0) {
      const col = cols[0].column_name;
      const s = await q(
        `SELECT COALESCE(SUM(${col}),0)::numeric AS sales
         FROM orders
         WHERE user_id=$1 AND to_char(created_at,'YYYY-MM')=$2`,
        [id, ym]
      );
      salesValue = Number(s[0]?.sales || 0);
    } else {
      const oi = await q(`SELECT to_regclass('public.order_items') IS NOT NULL AS exist`);
      const orderItemsExist = !!oi[0]?.exist;
      if (orderItemsExist) {
        const s = await q(
          `SELECT COALESCE(SUM(oi.qty * COALESCE(oi.unit_price, p.price, 0)),0)::numeric AS sales
           FROM order_items oi
           JOIN orders o ON o.id = oi.order_id
           LEFT JOIN products p ON p.id = oi.product_id
           WHERE o.user_id=$1 AND to_char(o.created_at,'YYYY-MM')=$2`,
          [id, ym]
        );
        salesValue = Number(s[0]?.sales || 0);
      }
    }

    const metrics = {
      orders : orders[0]?.c || 0,
      visits : visits[0]?.c || 0,
      reports: reports[0]?.c || 0,
      sales  : salesValue,
    };

    const targets = {
      orders : user.target_orders || 0,
      visits : user.target_visits || 0,
      reports: user.target_reports || 0,
      sales  : user.target_sales || 0,
    };

    res.set('Cache-Control','no-store');
    res.json({ ym, metrics, targets });
  } catch (e) {
    console.error('GET /users/:id/summary error', e);
    res.status(500).json({ error: 'server error' });
  }
});

// صاحب الحساب فقط أو الأدمن يرفع/يحذف
function canEditThisUser(req, targetUserId) {
  return req.user?.role === 'admin' || Number(req.user?.id) === Number(targetUserId);
}

// POST /users/:id/avatar  (رفع/تغيير)
app.post('/users/:id/avatar', authRequired, uploadAvatar.single('avatar'), async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (!canEditThisUser(req, id)) return res.status(403).json({ error: 'forbidden' });
    if (!req.file) return res.status(400).json({ error: 'no file' });

    const relativeUrl = `/uploads/avatars/${req.file.filename}`;
    await q(`UPDATE users SET avatar_url=$2 WHERE id=$1`, [id, relativeUrl]);

    res.json({ ok: true, avatar_url: relativeUrl });
  } catch (e) {
    console.error('POST /users/:id/avatar', e);
    res.status(500).json({ error: 'server error' });
  }
});


// DELETE /users/:id/avatar  (حذف)
app.delete('/users/:id/avatar', authRequired, async (req, res) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (!canEditThisUser(req, id)) return res.status(403).json({ error: 'forbidden' });

    const rows = await q(`SELECT avatar_url FROM users WHERE id=$1`, [id]);
    const url = rows[0]?.avatar_url || null;

    if (url) {
      const filePath = path.join(__dirname, url.replace(/^\/+/, '')); // يحوّل /uploads/... إلى مسار
      fs.promises.unlink(filePath).catch(()=>{});
    }

    await q(`UPDATE users SET avatar_url=NULL WHERE id=$1`, [id]);
    res.json({ ok: true });
  } catch (e) {
    console.error('DELETE /users/:id/avatar', e);
    res.status(500).json({ error: 'server error' });
  }
});

// خدمة الملفات الثابتة (حتى يمكن تصفحها من الواجهة)
app.use('/uploads', express.static(path.join(process.cwd(), 'uploads')));

// رفع صورة الحساب (الحقل form-data اسمه "avatar")
app.post('/users/avatar', authRequired, async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'no file' });

    const relativeUrl = `/uploads/avatars/${req.file.filename}`;
    await q('UPDATE users SET avatar_url=$2 WHERE id=$1', [req.user.id, relativeUrl]);

    // (اختياري) إشعار
    try {
      await notify(req.user.id, 'Profile photo updated', 'Your profile photo was changed.', {
        target_type: 'user',
        target_id: req.user.id,
        target_url: '/(menu)/account',
      });
    } catch {}

    res.json({ ok: true, avatar_url: relativeUrl });
  } catch (err) {
    console.error('POST /users/avatar error', err);
    res.status(500).json({ error: 'upload failed' });
  }
});

// حذف صورة الحساب
app.delete('/users/avatar', authRequired, async (req, res) => {
  try {
    const row = (await q('SELECT avatar_url FROM users WHERE id=$1', [req.user.id]))[0];
    const url = row?.avatar_url;

    if (url) {
      // url شكله يبدأ بـ /uploads/avatars/.. → حوّله لمسار فعلي
      const filePath = path.join(__dirname, url.replace(/^\//, '')); // يشيل أول سلاش لو موجود
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    }

    await q('UPDATE users SET avatar_url=NULL WHERE id=$1', [req.user.id]);

    // (اختياري) إشعار
    try {
      await notify(req.user.id, 'Profile photo removed', 'Your profile photo was removed.', {
        target_type: 'user',
        target_id: req.user.id,
        target_url: '/(menu)/account',
      });
    } catch {}

    res.json({ ok: true });
  } catch (err) {
    console.error('DELETE /users/avatar error', err);
    res.status(500).json({ error: 'delete failed' });
  }
});

// (اختياري) جلب رابط الصورة الحالية
app.get('/users/me/avatar', authRequired, async (req, res) => {
  try {
    const row = (await q('SELECT avatar_url FROM users WHERE id=$1', [req.user.id]))[0];
    res.json({ avatar_url: row?.avatar_url || null });
  } catch (e) {
    res.status(500).json({ error: 'server error' });
  }
});

/* ================= app-settings ================= */
// GET /settings/app  ← جلب إعدادات المستخدم (prefs JSON)
app.get('/settings/app', authRequired, async (req, res) => {
  const rows = await q(`SELECT prefs FROM user_settings WHERE user_id=$1`, [req.user.id]);
  const prefs = rows[0]?.prefs || {};
  res.json({ prefs });
});

// POST /settings/app ← حفظ كامل الـ JSON (استبدال)
app.post('/settings/app', authRequired, async (req, res) => {
  const prefs = req.body?.prefs;
  if (!prefs || typeof prefs !== 'object') return res.status(400).json({ error:'bad prefs' });

  await q(`
    INSERT INTO user_settings (user_id, prefs, updated_at)
    VALUES ($1, $2, now())
    ON CONFLICT (user_id) DO UPDATE SET prefs=EXCLUDED.prefs, updated_at=now()
  `, [req.user.id, prefs]);

  res.json({ ok:true });
});

// PATCH /settings/app ← دمج جزئي (merge)
app.patch('/settings/app', authRequired, async (req, res) => {
  const incoming = req.body?.prefs;
  if (!incoming || typeof incoming !== 'object') return res.status(400).json({ error:'bad prefs' });

  await q(`
    INSERT INTO user_settings (user_id, prefs, updated_at)
    VALUES ($1, $2, now())
    ON CONFLICT (user_id) DO UPDATE
    SET prefs = COALESCE(user_settings.prefs,'{}'::jsonb) || $2::jsonb,
        updated_at = now()
  `, [req.user.id, incoming]);

  res.json({ ok:true });
});


// ====== إدارة الصلاحيات (permissions) ======
app.get('/permissions/roles', authRequired, async (req, res) => {
  try {
    const rows = await q('SELECT role, perms FROM role_permissions ORDER BY role');
    res.json(rows);
  } catch (e) {
    console.error('GET /permissions/roles', e);
    res.status(500).json({ error: 'server error' });
  }
});

// جلب صلاحيات دور محدد
// فوق: تأكد عندك authRequired + onlyAdmin

// ارجاع قائمة الأدوار
app.get('/permissions/roles', authRequired, onlyAdmin, async (_req, res) => {
  res.json(['admin','med_rep','sales_rep']);
});

// ارجاع صلاحيات دور
app.get('/permissions/roles/:role', authRequired, onlyAdmin, async (req, res) => {
  const role = String(req.params.role||'').toLowerCase();
  if (!['admin','med_rep','sales_rep'].includes(role)) return res.status(400).json({ error:'bad role' });

  const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [role]);
  const raw = rows[0]?.perms || {};
  // لو مدير ومعرّف بـ "*" رجّع كل شيء = true مبدئيًا
  if (role === 'admin' && (raw['*'] === true)) {
    return res.json({ '*': true }); // واجهتك تتعامل ويا مفاتيح معيّنة؛ أو اعتبره “الكل”
  }
  res.json(raw);
});

// حفظ صلاحيات دور
app.put('/permissions/roles/:role', authRequired, onlyAdmin, async (req, res) => {
  const role = String(req.params.role||'').toLowerCase();
  if (!['admin','med_rep','sales_rep'].includes(role)) return res.status(400).json({ error:'bad role' });

  const body = req.body || {};
  if (typeof body !== 'object') return res.status(400).json({ error:'bad payload' });

  await q(`
    INSERT INTO role_permissions(role, perms) VALUES ($1, $2::jsonb)
    ON CONFLICT (role) DO UPDATE SET perms = EXCLUDED.perms
  `, [role, body]);

  res.json({ ok:true });
});

// تحديث جزئي (PATCH): يدمج المفاتيح المرسلة فقط
app.patch('/roles/:role/permissions', authRequired, onlyAdmin, async (req, res) => {
  try {
    const role = String(req.params.role || '').toLowerCase();
    if (!['admin','med_rep','sales_rep'].includes(role)) {
      return res.status(400).json({ error: 'bad role' });
    }
    const patch = req.body?.perms;
    if (!patch || typeof patch !== 'object' || Array.isArray(patch)) {
      return res.status(400).json({ error: 'perms must be an object' });
    }

    const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [role]);
    const current = rows[0]?.perms || {};
    const merged = { ...current, ...patch };

    await q(
      `INSERT INTO role_permissions (role, perms, updated_by, updated_at)
       VALUES ($1,$2,$3,now())
       ON CONFLICT (role) DO UPDATE SET perms=EXCLUDED.perms, updated_by=EXCLUDED.updated_by, updated_at=now()`,
      [role, merged, req.user.id]
    );
    invalidatePerms(role);
    res.json({ ok: true, perms: merged });
  } catch (e) {
    console.error('PATCH /roles/:role/permissions error', e);
    res.status(500).json({ error: 'server error' });
  }
});

// منح صلاحية واحدة (سريع)
app.post('/roles/:role/permissions/grant', authRequired, onlyAdmin, async (req, res) => {
  const role = String(req.params.role || '').toLowerCase();
  const perm = String(req.body?.perm || '').trim();
  if (!['admin','med_rep','sales_rep'].includes(role)) return res.status(400).json({ error: 'bad role' });
  if (!perm) return res.status(400).json({ error: 'perm required' });

  const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [role]);
  const current = rows[0]?.perms || {};
  current[perm] = true;

  await q(
    `INSERT INTO role_permissions (role, perms, updated_by, updated_at)
     VALUES ($1,$2,$3,now())
     ON CONFLICT (role) DO UPDATE SET perms=EXCLUDED.perms, updated_by=EXCLUDED.updated_by, updated_at=now()`,
    [role, current, req.user.id]
  );
  invalidatePerms(role);
  res.json({ ok: true, perms: current });
});

// سحب/تعطيل صلاحية واحدة
app.post('/roles/:role/permissions/revoke', authRequired, onlyAdmin, async (req, res) => {
  const role = String(req.params.role || '').toLowerCase();
  const perm = String(req.body?.perm || '').trim();
  if (!['admin','med_rep','sales_rep'].includes(role)) return res.status(400).json({ error: 'bad role' });
  if (!perm) return res.status(400).json({ error: 'perm required' });

  const rows = await q(`SELECT perms FROM role_permissions WHERE role=$1`, [role]);
  const current = rows[0]?.perms || {};
  current[perm] = false;

  await q(
    `INSERT INTO role_permissions (role, perms, updated_by, updated_at)
     VALUES ($1,$2,$3,now())
     ON CONFLICT (role) DO UPDATE SET perms=EXCLUDED.perms, updated_by=EXCLUDED.updated_by, updated_at=now()`,
    [role, current, req.user.id]
  );
  invalidatePerms(role);
  res.json({ ok: true, perms: current });
});


// اختياري: مصيدة للأخطاء غير الملتقطة
process.on('unhandledRejection', (err) => {
  console.error('UNHANDLED REJECTION:', err);
});
process.on('uncaughtException', (err) => {
  console.error('UNCAUGHT EXCEPTION:', err);
});

// Graceful shutdown (مفيد على Render)
let server;
async function start() {
  try {
    // 1) تأكد اتصال قاعدة البيانات (إن كان عندك db.connect())
    if (typeof db?.connect === 'function') {
      await db.connect();
      console.log('DB connected ✅');
    }

    // 2) نفّذ المايغريشن/إنشاء السكيمة
    await ensureSchema();

    // 3) البذور: خلّيها idempotent أو فعّلها فقط إذا مطلوب
    if (process.env.SEED === 'true') {
      await seedUsers(); // داخلها تحقّق إذا المستخدم موجود قبل الإدخال
      console.log('Seed done (users) ✅');
    }

    // 4) شغّل السيرفر
    const PORT = process.env.PORT || 3000;
    server = app.listen(PORT, '0.0.0.0', () => {
      console.log(`API listening on http://0.0.0.0:${PORT}`);
    });

  } catch (e) {
    console.error('bootstrap error ❌', e);
    // إذا فشلت السكيمة/اتصال DB، من المنطقي نخرج بكود خطأ
    process.exit(1);
  }
}

start();

// إيقاف مرتب
['SIGINT', 'SIGTERM'].forEach((sig) => {
  process.on(sig, async () => {
    try {
      console.log(`Received ${sig}, shutting down gracefully...`);
      if (server) await new Promise((res) => server.close(res));
      if (typeof db?.end === 'function') await db.end();
      process.exit(0);
    } catch (e) {
      console.error('Error during shutdown', e);
      process.exit(1);
    }
  });
});