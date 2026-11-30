export interface Env {
  VAULT_DB: D1Database;
  /** Optional secret; when set, POST /api/init requires it (`wrangler secret put SETUP_TOKEN`). */
  SETUP_TOKEN?: string;
  /** Optional comma-separated allowed CORS origins (defaults to `*` for extension/local clients). */
  ALLOWED_ORIGINS?: string;
}

export interface KdfParams {
  algorithm: string;
  memory_kib: number;
  iterations: number;
  parallelism: number;
  salt_b64: string;
}

export interface WrappedVaultKey {
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
}

export interface EncryptedItem {
  id: string;
  revision: number;
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
  deleted: boolean;
  updated_at: string;
}

export interface VaultMetaRow {
  id: number;
  version: string;
  kdf_json: string;
  wrapped_vault_key_json: string;
  auth_salt_b64: string;
  auth_hash_b64: string;
  totp_secret_b32: string | null;
  last_totp_step: number;
  sync_seq: number;
  failed_attempts: number;
  locked_until: number;
  created_at: string;
  updated_at: string;
}

export interface InitVaultRequest {
  setup_token?: string;
  version: string;
  kdf: KdfParams;
  wrapped_vault_key: WrappedVaultKey;
  auth_key_b64: string;
  totp_secret_b32?: string;
  totp_code?: string;
  device_label?: string;
}

export interface LoginRequest {
  auth_key_b64: string;
  totp_code?: string;
  device_label?: string;
}

export interface RotateMasterRequest {
  current_auth_key_b64: string;
  totp_code?: string;
  new_kdf: KdfParams;
  new_wrapped_vault_key: WrappedVaultKey;
  new_auth_key_b64: string;
}

export interface PutItemRequest {
  expected_revision: number;
  item_revision: number;
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
  deleted: boolean;
  updated_at: string;
}
