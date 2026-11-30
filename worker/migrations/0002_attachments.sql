-- Flarepass D1 Schema (v2): Zero-knowledge encrypted file attachments.
-- Ciphertext is authenticated with AES-256-GCM AAD `vw-v1:att:{id}:item:{item_id}`.

CREATE TABLE IF NOT EXISTS attachments (
  id TEXT PRIMARY KEY,
  item_id TEXT NOT NULL,
  version TEXT NOT NULL,
  nonce_b64 TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  size_bytes INTEGER NOT NULL,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_attachments_item_id ON attachments (item_id);
