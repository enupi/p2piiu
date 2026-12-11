/**
 * p2piiu Signaling Server (Cloudflare Workers + KV)
 *
 * Minimal JSON API for exchanging WireGuard public keys and STUN-discovered UDP endpoints:
 *   GET  /health
 *   POST /register                  (Authorization: Bearer <SECRET_TOKEN>)
 *   GET  /peer?public_key=<base64>  (Authorization: Bearer <SECRET_TOKEN>)
 */

export interface KVNamespaceLike {
  get(key: string): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface Env {
  PEERS: KVNamespaceLike;
  SECRET_TOKEN: string;
  PEER_TTL_SECONDS?: string;
}

interface RegisterBody {
  public_key: string;
  endpoint: string;
}

interface StoredPeer {
  public_key: string;
  endpoint: string;
  updated_at: number;
}

// Standard Base64-encoded 32-byte WireGuard key (44 chars ending with '=')
const WG_KEY_RE = /^[A-Za-z0-9+/]{43}=$/;
// IPv4:port or [IPv6]:port
const ENDPOINT_RE = /^(?:\d{1,3}(?:\.\d{1,3}){3}|\[[0-9a-fA-F:]+\]):\d{1,5}$/;

function jsonResponse(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

async function constantTimeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const viewA = new Uint8Array(hashA);
  const viewB = new Uint8Array(hashB);
  let diff = 0;
  for (let i = 0; i < viewA.length; i++) {
    diff |= viewA[i] ^ viewB[i];
  }
  return diff === 0 && a.length === b.length;
}

async function isAuthorized(request: Request, env: Env): Promise<boolean> {
  if (!env.SECRET_TOKEN) {
    return false;
  }
  const auth = request.headers.get("authorization") ?? "";
  if (!auth.startsWith("Bearer ")) {
    return false;
  }
  const token = auth.slice("Bearer ".length).trim();
  return constantTimeEqual(token, env.SECRET_TOKEN);
}

function isValidEndpoint(endpoint: string): boolean {
  if (!ENDPOINT_RE.test(endpoint)) {
    return false;
  }
  const lastColon = endpoint.lastIndexOf(":");
  const port = Number(endpoint.slice(lastColon + 1));
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

function kvKey(publicKey: string): string {
  return `peer:${publicKey}`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({ status: "ok" });
    }

    if (!(await isAuthorized(request, env))) {
      return jsonResponse({ error: "unauthorized" }, 401);
    }

    if (request.method === "POST" && url.pathname === "/register") {
      let body: Partial<RegisterBody>;
      try {
        body = (await request.json()) as Partial<RegisterBody>;
      } catch {
        return jsonResponse({ error: "invalid json body" }, 400);
      }

      const publicKey = typeof body.public_key === "string" ? body.public_key.trim() : "";
      const endpoint = typeof body.endpoint === "string" ? body.endpoint.trim() : "";

      if (!WG_KEY_RE.test(publicKey)) {
        return jsonResponse({ error: "invalid WireGuard public_key" }, 400);
      }
      if (!isValidEndpoint(endpoint)) {
        return jsonResponse({ error: "invalid endpoint format (expected ip:port)" }, 400);
      }

      const ttlParsed = Number(env.PEER_TTL_SECONDS ?? "300");
      const expirationTtl = Number.isFinite(ttlParsed) && ttlParsed >= 60 ? Math.floor(ttlParsed) : 300;
      const updatedAt = Math.floor(Date.now() / 1000);

      const record: StoredPeer = {
        public_key: publicKey,
        endpoint,
        updated_at: updatedAt,
      };

      await env.PEERS.put(kvKey(publicKey), JSON.stringify(record), { expirationTtl });
      return jsonResponse({ ok: true, ...record });
    }

    if (request.method === "GET" && url.pathname === "/peer") {
      const publicKey = (url.searchParams.get("public_key") ?? "").trim();
      if (!WG_KEY_RE.test(publicKey)) {
        return jsonResponse({ error: "invalid or missing public_key query parameter" }, 400);
      }

      const raw = await env.PEERS.get(kvKey(publicKey));
      if (!raw) {
        return jsonResponse({ error: "peer not found" }, 404);
      }

      return new Response(raw, {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store",
        },
      });
    }

    return jsonResponse({ error: "not found" }, 404);
  },
};
