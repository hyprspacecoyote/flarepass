import { errorResponse, jsonResponse } from "./auth.js";
import {
  handleGetMeta,
  handleInit,
  handleListSessions,
  handleLogin,
  handleLogout,
  handleRevokeOtherSessions,
  handleRevokeSession,
  handleRotateMaster,
  handleUpdateTotp,
} from "./routes/meta.js";
import {
  handleDeleteAttachment,
  handleGetAttachment,
  handlePutAttachment,
} from "./routes/attachments.js";
import { handleBackupExport, handlePutItem, handleSyncPull } from "./routes/sync.js";
import type { Env } from "./types.js";

function isAllowedOrigin(origin: string, env: Env): boolean {
  if (
    origin.startsWith("chrome-extension://") ||
    origin.startsWith("moz-extension://") ||
    origin === "tauri://localhost" ||
    origin === "http://tauri.localhost" ||
    origin.startsWith("http://localhost:") ||
    origin.startsWith("http://127.0.0.1:")
  ) {
    return true;
  }
  if (env.ALLOWED_ORIGINS) {
    const allowed = env.ALLOWED_ORIGINS.split(",").map((s) => s.trim());
    return allowed.includes(origin);
  }
  return false;
}

function corsHeaders(request: Request, env: Env): Record<string, string> {
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };

  const origin = request.headers.get("Origin");
  if (origin && isAllowedOrigin(origin, env)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function withCors(response: Response, request: Request, env: Env): Response {
  const headers = new Headers(response.headers);
  for (const [k, v] of Object.entries(corsHeaders(request, env))) {
    headers.set(k, v);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function requireJsonContentType(request: Request): Response | null {
  const ct = request.headers.get("Content-Type") ?? "";
  if (!ct.toLowerCase().startsWith("application/json")) {
    return errorResponse("Content-Type must be application/json", 415, "unsupported_media_type");
  }
  return null;
}

/** GET / — a plain page so opening the server address in a browser shows it's working. */
async function handleStatusPage(url: URL, env: Env): Promise<Response> {
  const meta = (await (await handleGetMeta(env)).json()) as { initialized?: boolean };
  const host = url.host.replace(/[<>&"]/g, "");
  const next = meta.initialized
    ? "This server has a vault. Open Flarepass and unlock it."
    : `Open the Flarepass extension or app, paste <b>${host}</b>, and click Continue to create your vault.`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Flarepass</title>
<style>body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center;background:#f7f7f8;color:#1d1d1f}main{max-width:28rem;padding:2rem}h1{font-size:1.25rem;margin:0 0 .5rem}h1::before{content:"";display:inline-block;width:.6em;height:.6em;border-radius:50%;background:#2ea043;margin-right:.5em;vertical-align:.1em}p{margin:0;color:#555}@media(prefers-color-scheme:dark){body{background:#161618;color:#f2f2f2}p{color:#aaa}}</style></head>
<body><main><h1>Flarepass server is running</h1><p>${next}</p></main></body></html>`;
  return new Response(html, {
    headers: {
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'",
      "Cache-Control": "no-store",
    },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(request, env) });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    let response: Response;
    try {
      if ((method === "POST" || method === "PUT") && path !== "/api/logout") {
        const ctErr = requireJsonContentType(request);
        if (ctErr) {
          return withCors(ctErr, request, env);
        }
      }

      if (method === "GET" && path === "/") {
        response = await handleStatusPage(url, env);
      } else if (method === "GET" && path === "/api/health") {
        response = jsonResponse({ ok: true, service: "flarepass" });
      } else if (method === "GET" && path === "/api/meta") {
        response = await handleGetMeta(env);
      } else if (method === "POST" && path === "/api/init") {
        response = await handleInit(request, env);
      } else if (method === "POST" && path === "/api/login") {
        response = await handleLogin(request, env);
      } else if (method === "POST" && path === "/api/logout") {
        response = await handleLogout(request, env);
      } else if (method === "POST" && path === "/api/rotate-master") {
        response = await handleRotateMaster(request, env);
      } else if (method === "POST" && path === "/api/totp") {
        response = await handleUpdateTotp(request, env);
      } else if (method === "GET" && path === "/api/sessions") {
        response = await handleListSessions(request, env);
      } else if (method === "DELETE" && path === "/api/sessions") {
        response = await handleRevokeOtherSessions(request, env);
      } else if (method === "DELETE" && path.startsWith("/api/sessions/")) {
        let sessionId: string;
        try {
          sessionId = decodeURIComponent(path.slice("/api/sessions/".length));
        } catch {
          response = errorResponse("Malformed session ID", 400, "invalid_session_id");
          return withCors(response, request, env);
        }
        response = await handleRevokeSession(request, env, sessionId);
      } else if (method === "GET" && path === "/api/sync") {
        response = await handleSyncPull(request, env);
      } else if (method === "GET" && path === "/api/backup") {
        response = await handleBackupExport(request, env);
      } else if (method === "PUT" && path.startsWith("/api/items/")) {
        let itemId: string;
        try {
          itemId = decodeURIComponent(path.slice("/api/items/".length));
        } catch {
          response = errorResponse("Malformed URL encoding in item ID", 400, "invalid_item_id");
          return withCors(response, request, env);
        }
        response = await handlePutItem(request, env, itemId);
      } else if (path.startsWith("/api/attachments/")) {
        let attachmentId: string;
        try {
          attachmentId = decodeURIComponent(path.slice("/api/attachments/".length));
        } catch {
          response = errorResponse(
            "Malformed URL encoding in attachment ID",
            400,
            "invalid_attachment_id",
          );
          return withCors(response, request, env);
        }
        if (method === "PUT") {
          response = await handlePutAttachment(request, env, attachmentId);
        } else if (method === "GET") {
          response = await handleGetAttachment(request, env, attachmentId);
        } else if (method === "DELETE") {
          response = await handleDeleteAttachment(request, env, attachmentId);
        } else {
          response = errorResponse("Method not allowed", 405, "method_not_allowed");
        }
      } else {
        response = errorResponse("Not found", 404, "not_found");
      }
    } catch (err) {
      console.error("Unhandled worker error:", err);
      response = errorResponse("Internal server error", 500, "internal_error");
    }

    return withCors(response, request, env);
  },
};
