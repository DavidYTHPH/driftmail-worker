-- Driftmail persistent inbox schema (Cloudflare D1 / SQLite)

CREATE TABLE IF NOT EXISTS users (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  username      TEXT UNIQUE NOT NULL,       -- local part only, lowercase (e.g. "amber.breeze53")
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS inboxes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  address    TEXT UNIQUE NOT NULL,          -- full address, e.g. "amber.breeze53@yourdomain.com"
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_inboxes_user ON inboxes(user_id);

CREATE TABLE IF NOT EXISTS messages (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  inbox_id      INTEGER NOT NULL REFERENCES inboxes(id) ON DELETE CASCADE,
  from_address  TEXT,
  from_name     TEXT,
  subject       TEXT,
  text_body     TEXT,
  html_body     TEXT,
  received_at   INTEGER NOT NULL,
  is_read       INTEGER NOT NULL DEFAULT 0,
  size_bytes    INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_messages_inbox ON messages(inbox_id, received_at DESC);

CREATE TABLE IF NOT EXISTS attachments (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  message_id   INTEGER NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  filename     TEXT,
  content_type TEXT,
  size_bytes   INTEGER,
  r2_key       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id);
