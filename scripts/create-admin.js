// Usage: npm run create-admin -- you@example.com "StrongPassword123"
import 'dotenv/config';
import pg from 'pg';
import { hashPassword } from '../lib-auth.js';

const [email, password] = process.argv.slice(2);
if (!email || !password || password.length < 10) {
  console.error('Usage: npm run create-admin -- email "password (min 10 chars)"');
  process.exit(1);
}
const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const hash = await hashPassword(password);
await pool.query(
  `INSERT INTO website_admins (email, password_hash) VALUES ($1, $2)
   ON CONFLICT (email) DO UPDATE SET password_hash = EXCLUDED.password_hash`,
  [email.trim().toLowerCase(), hash]
);
console.log('Admin saved:', email);
await pool.end();
