import type {
  KdfParams,
  PutItemRequest,
  PutItemResponse,
  SyncPullResponse,
  VaultMetadata,
  VaultMetaPublic,
  WrappedVaultKey,
} from "./types.js";

export interface ActiveSessionInfo {
  id: string;
  device_label: string;
  created_at: number;
  expires_at: number;
  is_current: boolean;
}

export class ApiError extends Error {
  constructor(public status: number, public code: string | undefined, message: string, public body?: unknown) {
    super(message);
  }
}

interface AttachmentPayload {
  item_id: string; version: string; nonce_b64: string; ciphertext_b64: string; size_bytes: number; created_at: string;
}

export class WorkerApiClient {
  private baseUrl: string;
  constructor(baseUrl: string, private token: string | null = null) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
  }

  private async req<T>(path: string, method = "GET", body?: unknown): Promise<T> {
    const headers: Record<string, string> = {};
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (this.token) headers.Authorization = `Bearer ${this.token}`;
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    const json = text ? JSON.parse(text) : null;
    if (!res.ok) throw new ApiError(res.status, json?.code, json?.error ?? `HTTP ${res.status}`, json);
    return json as T;
  }

  getMeta = () => this.req<VaultMetaPublic>("/api/meta");
  initVault = (payload: {
    setup_token?: string;
    version: string;
    kdf: KdfParams;
    wrapped_vault_key: WrappedVaultKey;
    auth_key_b64: string;
    device_label?: string;
  }) => this.req<{ token: string; expires_at: number; metadata: VaultMetadata }>("/api/init", "POST", payload);
  login = (payload: { auth_key_b64: string; totp_code?: string; device_label?: string; since?: number }) =>
    this.req<{ token: string; expires_at: number; metadata: VaultMetadata; sync?: SyncPullResponse }>("/api/login", "POST", payload);
  logout = () => this.req<{ ok: boolean }>("/api/logout", "POST");
  syncPull = (since: number) => this.req<SyncPullResponse>(`/api/sync?since=${encodeURIComponent(String(since))}`);
  putItem = (id: string, body: PutItemRequest) => this.req<PutItemResponse>(`/api/items/${encodeURIComponent(id)}`, "PUT", body);
  putAttachment = (id: string, body: AttachmentPayload) => this.req<{ ok: boolean; id: string }>(`/api/attachments/${encodeURIComponent(id)}`, "PUT", body);
  getAttachment = (id: string) => this.req<AttachmentPayload & { id: string }>(`/api/attachments/${encodeURIComponent(id)}`);
  deleteAttachment = (id: string) => this.req<{ ok: boolean; id: string }>(`/api/attachments/${encodeURIComponent(id)}`, "DELETE");
  listSessions = () => this.req<{ sessions: ActiveSessionInfo[] }>("/api/sessions");
  revokeSession = (id: string) => this.req<{ ok: boolean }>(`/api/sessions/${encodeURIComponent(id)}`, "DELETE");
  revokeOtherSessions = () => this.req<{ ok: boolean; revoked: number }>("/api/sessions", "DELETE");
  rotateMaster = (payload: {
    current_auth_key_b64: string;
    totp_code?: string;
    new_kdf: KdfParams;
    new_wrapped_vault_key: WrappedVaultKey;
    new_auth_key_b64: string;
  }) => this.req<{ ok: boolean }>("/api/rotate-master", "POST", payload);
  updateTotp = (payload: {
    current_auth_key_b64: string;
    totp_secret_b32: string | null;
    totp_code?: string;
    current_totp_code?: string;
  }) => this.req<{ ok: boolean; totp_required: boolean }>("/api/totp", "POST", payload);
  exportBackup = () => this.req<Record<string, unknown>>("/api/backup");
}
