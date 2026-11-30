-- Flarepass D1 Schema (v1)
-- Zero-knowledge: only authenticated ciphertext, KDF params, wrapped vault key,
-- salted auth verifier, and opaque hashed session tokens are stored.

CREATE TABLE IF NOT EXISTS vault_meta (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  version TEXT NOT NULL,
  kdf_json TEXT NOT NULL,
  wrapped_vault_key_json TEXT NOT NULL,
  auth_salt_b64 TEXT NOT NULL,
  auth_hash_b64 TEXT NOT NULL,
  totp_secret_b32 TEXT,
  last_totp_step INTEGER NOT NULL DEFAULT 0,
  sync_seq INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vault_meta_history (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  version TEXT NOT NULL,
  kdf_json TEXT NOT NULL,
  wrapped_vault_key_json TEXT NOT NULL,
  auth_salt_b64 TEXT NOT NULL,
  auth_hash_b64 TEXT NOT NULL,
  rotated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS items (
  id TEXT PRIMARY KEY,
  item_revision INTEGER NOT NULL,
  sync_seq INTEGER NOT NULL UNIQUE,
  version TEXT NOT NULL,
  nonce_b64 TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  deleted INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_items_sync_seq ON items (sync_seq);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash_b64 TEXT PRIMARY KEY,
  device_label TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions (expires_at);
