export type ItemType = "login" | "note" | "card" | "api_key" | "identity" | "ssh_key";
export type AgentPolicy = "prompt" | "allow" | "deny";
export type TotpAlgorithm = "SHA1" | "SHA256" | "SHA512";
export type UriMatchMode = "base_domain" | "host" | "starts_with" | "exact" | "regex" | "never";

export interface UriRule {
  uri: string;
  match_mode: UriMatchMode;
}

export interface IdentityDetails {
  full_name?: string;
  email?: string;
  phone?: string;
  company?: string;
  address1?: string;
  address2?: string;
  city?: string;
  state?: string;
  postal_code?: string;
  country?: string;
}

export interface SshKeyDetails {
  public_key?: string;
  private_key?: string;
  fingerprint?: string;
}

export interface PasswordHistoryEntry {
  password: string;
  changed_at: string;
}

export interface AttachmentMeta {
  id: string;
  filename: string;
  mime_type: string;
  size_bytes: number;
  created_at: string;
}

export interface GeneratorHistoryEntry {
  value: string;
  mode: "password" | "passphrase";
  created_at: string;
}

export interface PinWrappedKey {
  version: string;
  kdf: KdfParams;
  nonce_b64: string;
  ciphertext_b64: string;
}

export interface ExtensionSettings {
  auto_lock_minutes: number;
  lock_on_browser_restart: boolean;
  biometric_unlock_enabled: boolean;
  pin_unlock_enabled: boolean;
  pin_require_master_on_restart: boolean;
  clipboard_clear_seconds: number;
  auto_copy_totp_on_fill: boolean;
  totp_rollover_seconds: number;
  inline_overlay_enabled: boolean;
  save_prompt_enabled: boolean;
  never_fill_domains: string[];
  trash_retention_days: number;
}

export interface TotpConfig {
  secret: string;
  issuer?: string;
  account?: string;
  digits: number;
  period: number;
  algorithm: TotpAlgorithm;
}

export type PasskeyPrivateKey =
  | { format: "jwk"; value: string }
  | { format: "pkcs8_b64"; value: string };

export interface PasskeyRecord {
  credential_id: string;
  rp_id: string;
  rp_name?: string;
  user_handle: string;
  user_name: string;
  user_display_name?: string;
  private_key: PasskeyPrivateKey;
  sign_count: number;
  created_at: string;
}

export interface CardDetails {
  cardholder_name?: string;
  number?: string;
  brand?: string;
  exp_month?: string;
  exp_year?: string;
  code?: string;
}

export interface CustomField {
  label: string;
  value: string;
  hidden: boolean;
}

export interface VaultItem {
  id: string;
  type: ItemType;
  title: string;
  domains: string[];
  uris?: UriRule[];
  app_ids?: string[];
  username?: string;
  password?: string;
  password_history?: PasswordHistoryEntry[];
  totp?: TotpConfig;
  passkeys?: PasskeyRecord[];
  card?: CardDetails;
  identity?: IdentityDetails;
  ssh_key?: SshKeyDetails;
  attachments?: AttachmentMeta[];
  favorite: boolean;
  preferred_for_domain: boolean;
  tags?: string[];
  agent_policy: AgentPolicy;
  notes?: string;
  custom_fields?: CustomField[];
  /** Row icon: absent = two-letter monogram, "site" = the site's favicon, otherwise a symbol name. */
  icon?: string;
  trashed_at?: string;
  last_used_at?: string;
  created_at: string;
  updated_at: string;
}

export interface KdfParams {
  algorithm: "argon2id";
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

export interface Tombstone {
  id: string;
  deleted_at: string;
}

export interface VaultMetaPublic {
  initialized: boolean;
  version: string;
  kdf: KdfParams | null;
  totp_required: boolean;
  setup_token_required?: boolean;
}

export interface VaultMetadata {
  version: string;
  kdf: KdfParams;
  wrapped_vault_key: WrappedVaultKey;
  latest_sync_seq: number;
}

export interface SyncPullResponse {
  latest_sync_seq: number;
  items: EncryptedItem[];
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

export interface PutItemResponse {
  id: string;
  item_revision: number;
  sync_seq: number;
}
