import express from 'express';
import cors from 'cors';
import multer from 'multer';
import crypto from 'node:crypto';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { pipeline } from 'node:stream/promises';
import dotenv from 'dotenv';
import pg from 'pg';
import { S3Client, PutObjectCommand, GetObjectCommand, HeadObjectCommand } from '@aws-sdk/client-s3';
import { hashPassword, verifyPassword, newToken, hashToken } from './lib-auth.js';
import { S3Client, PutObjectCommand, GetObjectCommand, HeadObjectCommand, ListObjectsV2Command } from '@aws-sdk/client-s3';

dotenv.config();
const __dirname = path.dirname(fileURLToPath(import.meta.url));

// ------------------------------------------------------------------ config
const PORT = process.env.PORT || 10000;
const allowedOrigins = (process.env.ALLOWED_ORIGIN || 'https://makki-madni-travel-tours.onrender.com')
  .split(',').map(s => s.trim().replace(/\/$/, '')).filter(Boolean);
const bucket = process.env.TIGRIS_BUCKET || 'makki-madni-website';
const publicMediaBaseUrl = (process.env.PUBLIC_MEDIA_BASE_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');
const SESSION_DAYS = Number(process.env.SESSION_DAYS || 7);
const TZ = process.env.STATS_TIMEZONE || 'Asia/Karachi';

if (!process.env.DATABASE_URL) console.error('DATABASE_URL (Neon connection string) is missing!');

const pool = new pg.Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 8,
  idleTimeoutMillis: 30000
});
pool.on('error', err => console.error('PG pool error:', err.message));
const q = (text, params) => pool.query(text, params);

const s3 = new S3Client({
  region: 'auto',
  endpoint: 'https://t3.storage.dev',
  credentials: {
    accessKeyId: process.env.TIGRIS_ACCESS_KEY_ID || '',
    secretAccessKey: process.env.TIGRIS_SECRET_ACCESS_KEY || ''
  }
});

// ------------------------------------------------------------------ app
const app = express();
app.set('trust proxy', 1);
app.use(cors({
  origin: (origin, cb) => cb(null, !origin || allowedOrigins.includes(origin)),
  methods: ['GET', 'HEAD', 'POST', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Range'],
  exposedHeaders: ['Content-Length', 'Content-Range', 'Accept-Ranges', 'Content-Type', 'ETag']
}));
app.use(express.json({ limit: '200kb' }));

const wrap = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

app.get('/health', wrap(async (_req, res) => {
  let db = false;
  try { await q('select 1'); db = true; } catch {}
  res.json({ ok: true, service: 'makki-madni-backend', database: db });
}));

async function getTigrisBucketUsage(targetBucket) {
  let continuationToken;
  let totalFiles = 0;
  let totalBytes = 0;

  do {
    const page = await s3.send(new ListObjectsV2Command({
      Bucket: targetBucket,
      ContinuationToken: continuationToken
    }));

    for (const obj of page.Contents || []) {
      totalFiles += 1;
      totalBytes += Number(obj.Size || 0);
    }

    continuationToken = page.IsTruncated ? page.NextContinuationToken : undefined;
  } while (continuationToken);

  return { files: totalFiles, bytes: totalBytes };
}

// ------------------------------------------------------------------ auth
const attempts = new Map(); // ip -> {count, resetAt}
function loginLimited(ip) {
  const now = Date.now();
  const rec = attempts.get(ip);
  if (!rec || rec.resetAt < now) return false;
  return rec.count >= 8;
}
function loginFailed(ip) {
  const now = Date.now();
  const rec = attempts.get(ip);
  if (!rec || rec.resetAt < now) attempts.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
  else rec.count++;
}

async function getAdmin(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token) return null;
  const { rows } = await q(
    `select a.id, a.email from admin_sessions s join website_admins a on a.id = s.admin_id
     where s.token_hash = $1 and s.expires_at > now()`, [hashToken(token)]);
  return rows[0] || null;
}
const requireAdmin = wrap(async (req, res, next) => {
  const admin = await getAdmin(req);
  if (!admin) return res.status(401).json({ error: 'Login verify nahi hua. Dobara login karein.' });
  req.admin = admin;
  next();
});

app.post('/api/auth/login', wrap(async (req, res) => {
  const ip = req.ip;
  if (loginLimited(ip)) return res.status(429).json({ error: 'Bohat zyada koshishein. 15 minute baad dobara try karein.' });
  const email = String(req.body?.email || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const { rows } = await q('select id, password_hash from website_admins where email = $1', [email]);
  // always run a hash comparison so timing doesn't reveal whether the email exists
  const ok = await verifyPassword(password, rows[0]?.password_hash || 'scrypt$00$00');
  if (!rows[0] || !ok) {
    loginFailed(ip);
    return res.status(401).json({ error: 'Email ya password galat hai.' });
  }
  const token = newToken();
  const expires = new Date(Date.now() + SESSION_DAYS * 86400000);
  await q('delete from admin_sessions where expires_at < now()');
  await q(
    `insert into admin_sessions (token_hash, admin_id, expires_at, ip, user_agent) values ($1,$2,$3,$4,$5)`,
    [hashToken(token), rows[0].id, expires, ip, String(req.headers['user-agent'] || '').slice(0, 250)]);
  await q('update website_admins set last_login_at = now() where id = $1', [rows[0].id]);
  res.json({ token, expires_at: expires.toISOString(), email });
}));

app.get('/api/auth/me', requireAdmin, (req, res) => res.json({ ok: true, email: req.admin.email }));

app.post('/api/auth/logout', wrap(async (req, res) => {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (token) await q('delete from admin_sessions where token_hash = $1', [hashToken(token)]);
  res.json({ ok: true });
}));

app.post('/api/auth/change-password', requireAdmin, wrap(async (req, res) => {
  const { current_password: cur = '', new_password: next = '' } = req.body || {};
  if (String(next).length < 10) return res.status(400).json({ error: 'Naya password kam az kam 10 characters ka ho.' });
  const { rows } = await q('select password_hash from website_admins where id = $1', [req.admin.id]);
  if (!await verifyPassword(String(cur), rows[0].password_hash)) return res.status(401).json({ error: 'Purana password galat hai.' });
  await q('update website_admins set password_hash = $1 where id = $2', [await hashPassword(String(next)), req.admin.id]);
  await q('delete from admin_sessions where admin_id = $1', [req.admin.id]); // sign out everywhere
  res.json({ ok: true });
}));

// ------------------------------------------------------------------ CMS content
const TABLES = new Set(['website_hotels', 'website_packages', 'website_ziyarat', 'website_reviews']);
const COLUMNS = ['name', 'city', 'badge', 'description', 'price', 'view_text', 'image_url', 'images', 'videos', 'pdfs', 'sort_order', 'is_visible'];
const JSON_COLUMNS = new Set(['images', 'videos', 'pdfs']);
const tableOf = req => (TABLES.has(req.params.table) ? req.params.table : null);

function cleanRow(body) {
  const out = {};
  for (const col of COLUMNS) {
    if (!(col in body)) continue;
    let v = body[col];
    if (JSON_COLUMNS.has(col)) v = JSON.stringify(Array.isArray(v) ? v : []);
    else if (col === 'sort_order') v = Number.parseInt(v, 10) || 0;
    else if (col === 'is_visible') v = Boolean(v);
    else if (v != null) v = String(v).slice(0, 5000);
    out[col] = v;
  }
  return out;
}

// Public: only visible rows. Admin (Bearer token + ?all=1): everything.
app.get('/api/content/:table', wrap(async (req, res) => {
  const table = tableOf(req);
  if (!table) return res.status(404).json({ error: 'Unknown table.' });
  let all = false;
  if (req.query.all === '1') {
    if (!await getAdmin(req)) return res.status(401).json({ error: 'Admin login required.' });
    all = true;
  }
  const { rows } = await q(
    `select * from ${table} ${all ? '' : 'where is_visible = true'} order by sort_order asc, created_at ${table === 'website_reviews' ? 'desc' : 'asc'}`);
  if (!all) res.setHeader('Cache-Control', 'public, max-age=20');
  res.json(rows);
}));

app.post('/api/content/:table', requireAdmin, wrap(async (req, res) => {
  const table = tableOf(req);
  if (!table) return res.status(404).json({ error: 'Unknown table.' });
  const row = cleanRow(req.body || {});
  const cols = Object.keys(row);
  const sql = cols.length
    ? `insert into ${table} (${cols.join(',')}) values (${cols.map((_, i) => `$${i + 1}`).join(',')}) returning *`
    : `insert into ${table} default values returning *`;
  const { rows } = await q(sql, cols.map(c => row[c]));
  res.status(201).json(rows[0]);
}));

app.patch('/api/content/:table/:id', requireAdmin, wrap(async (req, res) => {
  const table = tableOf(req);
  if (!table) return res.status(404).json({ error: 'Unknown table.' });
  const row = cleanRow(req.body || {});
  const cols = Object.keys(row);
  if (!cols.length) return res.status(400).json({ error: 'Nothing to update.' });
  const sets = cols.map((c, i) => `${c} = $${i + 1}`).concat('updated_at = now()');
  const { rows } = await q(
    `update ${table} set ${sets.join(', ')} where id = $${cols.length + 1} returning *`,
    [...cols.map(c => row[c]), req.params.id]);
  if (!rows[0]) return res.status(404).json({ error: 'Record not found.' });
  res.json(rows[0]);
}));

app.delete('/api/content/:table/:id', requireAdmin, wrap(async (req, res) => {
  const table = tableOf(req);
  if (!table) return res.status(404).json({ error: 'Unknown table.' });
  await q(`delete from ${table} where id = $1`, [req.params.id]);
  await q(`delete from website_events where content_id = $1`, [req.params.id]);
  res.json({ ok: true });
}));

// ------------------------------------------------------------------ analytics (public write, admin read)
const trackBuckets = new Map(); // visitor -> {n, resetAt}
function trackAllowed(key) {
  const now = Date.now();
  const r = trackBuckets.get(key);
  if (!r || r.resetAt < now) { trackBuckets.set(key, { n: 1, resetAt: now + 60000 }); return true; }
  return ++r.n <= 60;
}
const clip = (v, n) => (v == null ? null : String(v).slice(0, n));

app.post('/api/track', wrap(async (req, res) => {
  const b = req.body || {};
  const visitor = clip(b.visitor_key, 100);
  if (!visitor || !['page_view', 'media_view'].includes(b.event_type) || !trackAllowed(visitor + req.ip)) return res.json({ ok: true });
  await q(
    `insert into website_events (event_type, visitor_key, page_path, content_type, content_id, content_name, media_type, media_url)
     values ($1,$2,$3,$4,$5,$6,$7,$8)`,
    [b.event_type, visitor, clip(b.page_path, 500), clip(b.content_type, 50), clip(b.content_id, 100),
      clip(b.content_name, 300), clip(b.media_type, 30), clip(b.media_url, 1000)]);
  res.json({ ok: true });
}));

app.post('/api/heartbeat', wrap(async (req, res) => {
  const visitor = clip(req.body?.visitor_key, 100);
  if (visitor && trackAllowed('hb' + visitor + req.ip)) {
    await q(`insert into website_live_visitors (visitor_key, last_seen) values ($1, now())
             on conflict (visitor_key) do update set last_seen = now()`, [visitor]);
  }
  res.json({ ok: true });
}));

app.get('/api/admin/active-visitors', requireAdmin, wrap(async (_req, res) => {
  await q(`delete from website_live_visitors where last_seen < now() - interval '1 hour'`);
  const { rows } = await q(`select count(*)::int as n from website_live_visitors where last_seen > now() - interval '45 seconds'`);
  res.json(rows[0].n);
}));

app.get('/api/admin/analytics', requireAdmin, wrap(async (_req, res) => {
  const d = `(created_at at time zone $1)`;
  const today = `(now() at time zone $1)`;
  const [counts, daily, pages, media] = await Promise.all([
    q(`select
         count(distinct visitor_key) filter (where ${d}::date = ${today}::date)::int as today_visits,
         count(distinct visitor_key) filter (where date_trunc('month', ${d}) = date_trunc('month', ${today}))::int as month_visits,
         count(distinct visitor_key) filter (where date_trunc('year', ${d}) = date_trunc('year', ${today}))::int as yearly_visits,
         count(distinct visitor_key)::int as total_visits
       from website_events where event_type = 'page_view'`, [TZ]),
    q(`select to_char(g.day, 'YYYY-MM-DD') as day, coalesce(e.views, 0)::int as views
       from generate_series((now() at time zone $1)::date - 29, (now() at time zone $1)::date, interval '1 day') as g(day)
       left join (select (created_at at time zone $1)::date as day, count(*) as views
                  from website_events where event_type = 'page_view' and created_at > now() - interval '31 days' group by 1) e
         on e.day = g.day::date
       order by g.day`, [TZ]),
    q(`select page_path, count(*)::int as visits from website_events where event_type = 'page_view'
       group by page_path order by visits desc limit 15`),
    q(`select media_url, count(*)::int as views from website_events where event_type = 'media_view' and media_url is not null
       group by media_url order by views desc limit 500`)
  ]);
  res.json({
    ...counts.rows[0],
    media_views: media.rows.reduce((s, r) => s + r.views, 0),
    daily: daily.rows,
    pages: pages.rows,
    media: media.rows
  });
}));

app.get('/api/admin/usage', requireAdmin, wrap(async (_req, res) => {
  const [dbSize, files] = await Promise.all([
    q('select pg_database_size(current_database())::bigint as bytes'),
    q('select coalesce(sum(size_bytes),0)::bigint as bytes, count(*)::int as files from website_uploads')
  ]);
  res.json({
    database_bytes: Number(dbSize.rows[0].bytes),
    storage_bytes: Number(files.rows[0].bytes),
    storage_files: files.rows[0].files,
    measured_at: new Date().toISOString()
  });
}));

// ------------------------------------------------------------------ Tigris (bucket stays PRIVATE)
function safeObjectKey(rawKey) {
  const parts = String(rawKey || '').replace(/\\/g, '/').split('/').filter(Boolean);
  if (!parts.length || parts.some(p => p === '.' || p === '..')) return '';
  return parts.join('/');
}

app.get('/media/*', wrap(async (req, res) => {
  const key = safeObjectKey(req.params[0]);
  if (!key) return res.status(400).send('Invalid media key.');
  try {
    const range = req.headers.range;
    const result = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key, ...(range ? { Range: range } : {}) }));
    res.status(result.$metadata.httpStatusCode === 206 ? 206 : 200);
    res.setHeader('Content-Type', result.ContentType || 'application/octet-stream');
    res.setHeader('Cache-Control', result.CacheControl || 'public, max-age=86400');
    res.setHeader('Cross-Origin-Resource-Policy', 'cross-origin');
    res.setHeader('Accept-Ranges', 'bytes');
    if (result.ContentLength != null) res.setHeader('Content-Length', String(result.ContentLength));
    if (result.ContentRange) res.setHeader('Content-Range', result.ContentRange);
    if (result.ETag) res.setHeader('ETag', result.ETag);
    if (result.LastModified) res.setHeader('Last-Modified', result.LastModified.toUTCString());
    if (!result.Body) return res.status(404).end();
    await pipeline(result.Body, res);
  } catch (error) {
    const status = error?.$metadata?.httpStatusCode;
    if (status === 404 || error?.name === 'NoSuchKey' || error?.name === 'NotFound') return res.status(404).send('Media not found.');
    console.error('Tigris read error:', error?.name, error?.message);
    if (!res.headersSent) res.status(502).send('Media temporarily unavailable.');
    else res.destroy(error);
  }
}));

app.head('/media/*', wrap(async (req, res) => {
  const key = safeObjectKey(req.params[0]);
  if (!key) return res.status(400).end();
  try {
    const r = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
    res.setHeader('Content-Type', r.ContentType || 'application/octet-stream');
    res.setHeader('Accept-Ranges', 'bytes');
    if (r.ContentLength != null) res.setHeader('Content-Length', String(r.ContentLength));
    res.status(200).end();
  } catch (error) {
    res.status(error?.$metadata?.httpStatusCode === 404 ? 404 : 502).end();
  }
}));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const ok = ['image/jpeg', 'image/png', 'image/webp', 'image/gif', 'video/mp4', 'video/webm', 'video/ogg', 'application/pdf'].includes(file.mimetype);
    cb(ok ? null : new Error('Unsupported file type.'), ok);
  }
});

app.get('/api/admin/usage', requireAdmin, wrap(async (_req, res) => {
  const [dbSize, tigrisUsage] = await Promise.all([
    q('select pg_database_size(current_database())::bigint as bytes'),
    getTigrisBucketUsage(bucket)
  ]);

  res.json({
    database_bytes: Number(dbSize.rows[0].bytes),
    storage_bytes: tigrisUsage.bytes,
    storage_files: tigrisUsage.files,
    measured_at: new Date().toISOString()
  });
}));

// Admin check happens BEFORE multer reads the body, so strangers can't push 50 MB uploads at us.
app.post('/api/upload', requireAdmin, upload.single('file'), wrap(async (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'Upload file missing hai.' });
  if (!publicMediaBaseUrl) return res.status(500).json({ error: 'PUBLIC_MEDIA_BASE_URL Render Environment Variables mein set karein.' });
  const folder = String(req.body.folder || 'website').replace(/\\/g, '/').split('/')
    .filter(p => p && p !== '.' && p !== '..').join('/').slice(0, 100) || 'website';
  const ext = path.extname(req.file.originalname || '').toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 12);
  const key = `${folder}/${Date.now()}-${crypto.randomUUID()}${ext}`;
  await s3.send(new PutObjectCommand({
    Bucket: bucket, Key: key, Body: req.file.buffer, ContentType: req.file.mimetype,
    CacheControl: 'public, max-age=31536000, immutable'
  }));
  await q(`insert into website_uploads (object_key, size_bytes, mime_type) values ($1,$2,$3)
           on conflict (object_key) do nothing`, [key, req.file.size, req.file.mimetype]);
  res.json({ ok: true, key, url: `${publicMediaBaseUrl}/media/${key.split('/').map(encodeURIComponent).join('/')}` });
}));

// ------------------------------------------------------------------ errors
app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') return res.status(413).json({ error: 'File 50 MB se bari hai.' });
  console.error('Request error:', error?.message);
  const bad = error?.code === '22P02'; // invalid uuid etc.
  res.status(bad ? 400 : 500).json({ error: bad ? 'Invalid request.' : (error?.message || 'Server error.') });
});

// ------------------------------------------------------------------ startup: schema + first admin
async function init() {
  const sql = fs.readFileSync(path.join(__dirname, 'db', 'schema.sql'), 'utf8');
  await q(sql);
  const { rows } = await q('select count(*)::int as n from website_admins');
  const email = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD || '';
  if (rows[0].n === 0 && email && password.length >= 10) {
    await q('insert into website_admins (email, password_hash) values ($1,$2)', [email, await hashPassword(password)]);
    console.log('First admin created:', email, '(ab ADMIN_PASSWORD env variable Render se delete kar dein)');
  } else if (rows[0].n === 0) {
    console.warn('Koi admin nahi hai. ADMIN_EMAIL + ADMIN_PASSWORD (min 10 chars) set karein.');
  }
}

init()
  .catch(e => console.error('DB init failed:', e.message))
  .finally(() => app.listen(PORT, () => console.log(`Makki Madni backend listening on ${PORT}`)));
