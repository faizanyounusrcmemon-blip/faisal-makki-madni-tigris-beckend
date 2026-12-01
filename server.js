import express from 'express';
import cors from 'cors';
import multer from 'multer';
import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import { S3Client, PutObjectCommand, GetObjectCommand, HeadObjectCommand } from '@aws-sdk/client-s3';
import { pipeline } from 'node:stream/promises';

dotenv.config();
const app = express();
const PORT = process.env.PORT || 10000;
const allowedOrigin = process.env.ALLOWED_ORIGIN || 'https://makki-madni-travel-tours.onrender.com';
const supabaseUrl = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY || '';
const supabaseServiceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const bucket = process.env.TIGRIS_BUCKET || 'makki-madni-website';
// Public URLs are served by this service. The Tigris bucket itself stays PRIVATE.
const publicMediaBaseUrl = (process.env.PUBLIC_MEDIA_BASE_URL || process.env.RENDER_EXTERNAL_URL || '').replace(/\/$/, '');

app.use(cors({
  origin: allowedOrigin,
  methods: ['GET', 'HEAD', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization', 'Range'],
  exposedHeaders: ['Content-Length', 'Content-Range', 'Accept-Ranges', 'Content-Type', 'ETag']
}));
app.get('/health', (_req, res) => res.json({ ok: true, service: 'makki-madni-tigris-upload' }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const allowed = new Set([
      'image/jpeg', 'image/png', 'image/webp', 'image/gif',
      'video/mp4', 'video/webm', 'video/ogg', 'application/pdf'
    ]);
    cb(allowed.has(file.mimetype) ? null : new Error('Unsupported file type.'), allowed.has(file.mimetype));
  }
});

const s3 = new S3Client({
  region: 'auto',
  endpoint: 'https://t3.storage.dev',
  credentials: {
    accessKeyId: process.env.TIGRIS_ACCESS_KEY_ID || '',
    secretAccessKey: process.env.TIGRIS_SECRET_ACCESS_KEY || ''
  }
});

async function verifyAdmin(req) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  if (!token || !supabaseUrl || !supabaseAnonKey || !supabaseServiceRoleKey) return false;

  const authResponse = await fetch(`${supabaseUrl}/auth/v1/user`, {
    headers: { apikey: supabaseAnonKey, Authorization: `Bearer ${token}` }
  });
  if (!authResponse.ok) return false;
  const user = await authResponse.json();
  if (!user?.id) return false;

  const adminResponse = await fetch(`${supabaseUrl}/rest/v1/website_admins?select=user_id&user_id=eq.${encodeURIComponent(user.id)}&limit=1`, {
    headers: { apikey: supabaseServiceRoleKey, Authorization: `Bearer ${supabaseServiceRoleKey}` }
  });
  if (!adminResponse.ok) return false;
  const admins = await adminResponse.json();
  return Array.isArray(admins) && admins.some(row => row.user_id === user.id);
}

function safeObjectKey(rawKey) {
  const key = String(rawKey || '').replace(/\\/g, '/').replace(/^\/+/, '');
  const parts = key.split('/').filter(Boolean);
  if (!parts.length || parts.some(part => part === '.' || part === '..')) return '';
  return parts.join('/');
}

// Public, read-only media proxy. The Tigris bucket remains private and credentials never reach browsers.
// Supports byte ranges so HTML video/PDF viewers can seek without downloading the whole file.
app.get('/media/*', async (req, res) => {
  const key = safeObjectKey(req.params[0]);
  if (!key) return res.status(400).send('Invalid media key.');
  try {
    const range = req.headers.range;
    const result = await s3.send(new GetObjectCommand({
      Bucket: bucket,
      Key: key,
      ...(range ? { Range: range } : {})
    }));
    res.status(result.$metadata.httpStatusCode === 206 ? 206 : 200);
    res.setHeader('Content-Type', result.ContentType || 'application/octet-stream');
    res.setHeader('Cache-Control', result.CacheControl || 'public, max-age=86400');
    res.setHeader('Accept-Ranges', 'bytes');
    if (result.ContentLength != null) res.setHeader('Content-Length', String(result.ContentLength));
    if (result.ContentRange) res.setHeader('Content-Range', result.ContentRange);
    if (result.ETag) res.setHeader('ETag', result.ETag);
    if (result.LastModified) res.setHeader('Last-Modified', result.LastModified.toUTCString());
    if (result.ContentDisposition) res.setHeader('Content-Disposition', result.ContentDisposition);
    if (!result.Body) return res.status(404).end();
    await pipeline(result.Body, res);
  } catch (error) {
    const status = error?.$metadata?.httpStatusCode;
    if (status === 404 || error?.name === 'NoSuchKey' || error?.name === 'NotFound') {
      return res.status(404).send('Media not found.');
    }
    console.error('Tigris media read error:', error?.name, error?.message);
    if (!res.headersSent) res.status(502).send('Media temporarily unavailable.');
    else res.destroy(error);
  }
});

app.head('/media/*', async (req, res) => {
  const key = safeObjectKey(req.params[0]);
  if (!key) return res.status(400).end();
  try {
    const result = await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
    res.setHeader('Content-Type', result.ContentType || 'application/octet-stream');
    res.setHeader('Cache-Control', result.CacheControl || 'public, max-age=86400');
    res.setHeader('Accept-Ranges', 'bytes');
    if (result.ContentLength != null) res.setHeader('Content-Length', String(result.ContentLength));
    if (result.ETag) res.setHeader('ETag', result.ETag);
    return res.status(200).end();
  } catch (error) {
    return res.status(error?.$metadata?.httpStatusCode === 404 ? 404 : 502).end();
  }
});

app.post('/api/upload', upload.single('file'), async (req, res) => {
  try {
    if (!await verifyAdmin(req)) return res.status(401).json({ error: 'Admin login verify nahi hua. Dobara login karein.' });
    if (!req.file) return res.status(400).json({ error: 'Upload file missing hai.' });
    if (!publicMediaBaseUrl) return res.status(500).json({ error: 'PUBLIC_MEDIA_BASE_URL Render Environment Variables mein set karein.' });

    const folderInput = String(req.body.folder || 'website').replace(/\\/g, '/');
    const folder = folderInput.split('/').filter(part => part && part !== '.' && part !== '..').join('/').slice(0, 100) || 'website';
    const ext = path.extname(req.file.originalname || '').toLowerCase().replace(/[^.a-z0-9]/g, '').slice(0, 12);
    const key = `${folder}/${Date.now()}-${crypto.randomUUID()}${ext}`;

    await s3.send(new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: req.file.buffer,
      ContentType: req.file.mimetype,
      CacheControl: 'public, max-age=31536000, immutable'
    }));

    const encodedKey = key.split('/').map(encodeURIComponent).join('/');
    return res.json({ ok: true, key, url: `${publicMediaBaseUrl}/media/${encodedKey}` });
  } catch (error) {
    console.error('Tigris upload error:', error?.name, error?.message);
    return res.status(500).json({ error: error?.message || 'Tigris upload failed.' });
  }
});

app.use((error, _req, res, _next) => {
  if (error instanceof multer.MulterError && error.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'File 50 MB se bari hai.' });
  }
  return res.status(400).json({ error: error?.message || 'Upload request invalid.' });
});

app.listen(PORT, () => console.log(`Tigris upload service listening on ${PORT}`));
