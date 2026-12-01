-- Makki Madni Travel — Neon PostgreSQL schema (safe to run many times)

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ---------- Own login system ----------
CREATE TABLE IF NOT EXISTS website_admins (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  email         text UNIQUE NOT NULL,
  password_hash text NOT NULL,
  created_at    timestamptz NOT NULL DEFAULT now(),
  last_login_at timestamptz
);

CREATE TABLE IF NOT EXISTS admin_sessions (
  token_hash text PRIMARY KEY,
  admin_id   uuid NOT NULL REFERENCES website_admins(id) ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  ip         text,
  user_agent text
);
CREATE INDEX IF NOT EXISTS admin_sessions_expires_idx ON admin_sessions (expires_at);

-- ---------- CMS content ----------
CREATE TABLE IF NOT EXISTS website_hotels (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name        text NOT NULL DEFAULT '',
  city        text,
  badge       text DEFAULT '',
  description text DEFAULT '',
  price       text DEFAULT '',
  view_text   text DEFAULT '',
  image_url   text,
  images      jsonb NOT NULL DEFAULT '[]',
  videos      jsonb NOT NULL DEFAULT '[]',
  pdfs        jsonb NOT NULL DEFAULT '[]',
  sort_order  integer NOT NULL DEFAULT 0,
  is_visible  boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS website_packages  (LIKE website_hotels INCLUDING ALL);
CREATE TABLE IF NOT EXISTS website_ziyarat   (LIKE website_hotels INCLUDING ALL);
CREATE TABLE IF NOT EXISTS website_reviews   (LIKE website_hotels INCLUDING ALL);

-- ---------- Analytics ----------
CREATE TABLE IF NOT EXISTS website_events (
  id           bigserial PRIMARY KEY,
  event_type   text NOT NULL,
  visitor_key  text NOT NULL,
  page_path    text,
  content_type text,
  content_id   text,
  content_name text,
  media_type   text,
  media_url    text,
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS website_events_created_idx ON website_events (created_at);
CREATE INDEX IF NOT EXISTS website_events_content_idx ON website_events (content_id);

CREATE TABLE IF NOT EXISTS website_live_visitors (
  visitor_key text PRIMARY KEY,
  last_seen   timestamptz NOT NULL DEFAULT now()
);

-- ---------- Tigris upload log (for storage usage monitor) ----------
CREATE TABLE IF NOT EXISTS website_uploads (
  object_key text PRIMARY KEY,
  size_bytes bigint NOT NULL DEFAULT 0,
  mime_type  text,
  created_at timestamptz NOT NULL DEFAULT now()
);
