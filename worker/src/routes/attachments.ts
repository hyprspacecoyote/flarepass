import { errorResponse, jsonResponse, requireSession } from "../auth.js";
import type { Env } from "../types.js";
import { isValidBase64, isValidUuid } from "../validation.js";

const MAX_ATTACHMENT_CIPHERTEXT_B64 = 1_500_000; // ~1 MiB plaintext + GCM tag

interface PutAttachmentBody {
  item_id: string;
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
  size_bytes: number;
  created_at?: string;
}

interface AttachmentRow {
  id: string;
  item_id: string;
  version: string;
  nonce_b64: string;
  ciphertext_b64: string;
  size_bytes: number;
  created_at: string;
}

export async function handlePutAttachment(
  request: Request,
  env: Env,
  attachmentId: string,
): Promise<Response> {
  const session = await requireSession(request, env);
  if (session instanceof Response) {
    return session;
  }
  if (!isValidUuid(attachmentId)) {
    return errorResponse("Invalid attachment UUID", 400, "invalid_attachment_id");
  }

  let body: PutAttachmentBody;
  try {
    const raw = await request.json();
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return errorResponse("Invalid JSON body", 400, "invalid_json");
    }
    body = raw as PutAttachmentBody;
  } catch {
    return errorResponse("Invalid JSON body", 400, "invalid_json");
  }

  if (!isValidUuid(body.item_id)) {
    return errorResponse("Invalid item_id UUID", 400, "invalid_item_id");
  }
  if (body.version !== "vw-v1") {
    return errorResponse("Unsupported envelope version", 400, "unsupported_version");
  }
  if (!isValidBase64(body.nonce_b64, 12, 12)) {
    return errorResponse("nonce_b64 must decode to 12 bytes", 400, "invalid_nonce");
  }
  if (
    typeof body.ciphertext_b64 !== "string" ||
    body.ciphertext_b64.length === 0 ||
    body.ciphertext_b64.length > MAX_ATTACHMENT_CIPHERTEXT_B64 ||
    !isValidBase64(body.ciphertext_b64, 16)
  ) {
    return errorResponse(
      "ciphertext_b64 is invalid or exceeds 1 MiB limit",
      413,
      "attachment_too_large",
    );
  }
  const sizeBytes = Number(body.size_bytes);
  if (!Number.isInteger(sizeBytes) || sizeBytes < 0 || sizeBytes > 1_048_576) {
    return errorResponse("Invalid size_bytes (0..=1048576)", 400, "invalid_size");
  }

  const createdAt =
    typeof body.created_at === "string" && body.created_at.length > 0 && body.created_at.length <= 64
      ? body.created_at
      : new Date().toISOString();

  const writeRes = await env.VAULT_DB.prepare(
    `INSERT INTO attachments (id, item_id, version, nonce_b64, ciphertext_b64, size_bytes, created_at)
     SELECT ?1, ?2, ?3, ?4, ?5, ?6, ?7
     WHERE EXISTS (SELECT 1 FROM items WHERE id = ?2 AND deleted = 0)
     ON CONFLICT(id) DO UPDATE SET
       item_id = excluded.item_id,
       version = excluded.version,
       nonce_b64 = excluded.nonce_b64,
       ciphertext_b64 = excluded.ciphertext_b64,
       size_bytes = excluded.size_bytes,
       created_at = excluded.created_at`,
  )
    .bind(
      attachmentId,
      body.item_id,
      body.version,
      body.nonce_b64,
      body.ciphertext_b64,
      sizeBytes,
      createdAt,
    )
    .run();

  if ((writeRes.meta.changes ?? 0) !== 1) {
    return errorResponse("Parent item does not exist or was deleted", 404, "item_not_found");
  }

  return jsonResponse({
    ok: true,
    id: attachmentId,
    item_id: body.item_id,
    size_bytes: sizeBytes,
    created_at: createdAt,
  });
}

export async function handleGetAttachment(
  request: Request,
  env: Env,
  attachmentId: string,
): Promise<Response> {
  const session = await requireSession(request, env);
  if (session instanceof Response) {
    return session;
  }
  if (!isValidUuid(attachmentId)) {
    return errorResponse("Invalid attachment UUID", 400, "invalid_attachment_id");
  }

  const row = await env.VAULT_DB.prepare(
    `SELECT id, item_id, version, nonce_b64, ciphertext_b64, size_bytes, created_at
     FROM attachments WHERE id = ?`,
  )
    .bind(attachmentId)
    .first<AttachmentRow>();

  if (!row) {
    return errorResponse("Attachment not found", 404, "not_found");
  }

  return jsonResponse(row);
}

export async function handleDeleteAttachment(
  request: Request,
  env: Env,
  attachmentId: string,
): Promise<Response> {
  const session = await requireSession(request, env);
  if (session instanceof Response) {
    return session;
  }
  if (!isValidUuid(attachmentId)) {
    return errorResponse("Invalid attachment UUID", 400, "invalid_attachment_id");
  }

  await env.VAULT_DB.prepare("DELETE FROM attachments WHERE id = ?")
    .bind(attachmentId)
    .run();

  return jsonResponse({ ok: true, id: attachmentId });
}
