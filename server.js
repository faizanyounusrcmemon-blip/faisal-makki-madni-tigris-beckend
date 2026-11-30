import express from 'express';
import cors from 'cors';
import multer from 'multer';
import crypto from 'node:crypto';
import path from 'node:path';
import dotenv from 'dotenv';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';

dotenv.config();
const app = express();
const PORT = process.env.PORT || 10000;
const allowedOrigin = process.env.ALLOWED_ORIGIN || 'https://makki-madni-travel-tours.onrender.com';
const supabaseUrl = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const supabaseAnonKey = process.env.SUPABASE_ANON_KEY || '';
const supabaseServiceRoleKey = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const bucket = process.env.TIGRIS_BUCKET || 'makki-madni-website';
const publicBaseUrl = (process.env.TIGRIS_PUBLIC_BASE_URL || `https://${bucket}.t3.storage.dev`).replace(/\/$/, '');

app.use(cors({ origin: allowedOrigin, methods: ['GET', 'POST', 'OPTIONS'], allowedHeaders: ['Content-Type', 'Authorization'] }));
app.get('/health', (_req, res) => res.json({ ok: true, service: 'makki-madni-tigris-upload' }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 50 * 1024 * 1024, files: 1 },
  fileFilter: (_req, file, cb) => {
    const allowed = new Set(['image/jpeg','image/png','image/webp','image/gif','video/mp4','video/webm','video/ogg']);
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

app.post('/api/upload', upload.single('file'), async (req, res) => {
  try {
    if (!await verifyAdmin(req)) return res.status(401).json({ error: 'Admin login verify nahi hua. Dobara login karein.' });
    if (!req.file) return res.status(400).json({ error: 'Upload file missing hai.' });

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

    return res.json({ ok: true, key, url: `${publicBaseUrl}/${key.split('/').map(encodeURIComponent).join('/')}` });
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
