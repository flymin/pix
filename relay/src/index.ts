// Pix relay Worker: validates join requests and routes each rendezvous
// channel to its own Durable Object. The Worker never parses, stores, or
// logs application payloads; everything beyond the upgrade request is an
// opaque end-to-end encrypted frame.
//
// Self-host modification (upstream: ZainCheung/pix relay/src/index.ts):
// joins are gated on a channel allowlist (see registry.ts) and a
// bearer-authenticated admin API manages it. Unregistered channels are
// rejected with 403 before any per-channel state is created.

import { DurableObject } from "cloudflare:workers";
import { Registry } from "./registry";

export { RelayChannel } from "./channel";
export { Registry };

export interface Env {
  RELAY_CHANNEL: DurableObjectNamespace;
  REGISTRY: DurableObjectNamespace;
  ADMIN_TOKEN: string;
}

const CHANNEL_PATH = /^\/v1\/channel\/([0-9a-f]{64})$/;
const PROOF_PATTERN = /^[0-9a-f]{64}$/;
const SUPPORTED_PROTOCOL = "1";
const REGISTRY_STUB_NAME = "global";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/_admin" || url.pathname.startsWith("/_admin/")) {
      return handleAdmin(request, env);
    }

    const match = CHANNEL_PATH.exec(url.pathname);
    if (match === null) {
      return new Response("not found", { status: 404 });
    }
    if (request.method !== "GET") {
      return new Response("method not allowed", { status: 405 });
    }
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("expected a WebSocket upgrade", {
        status: 426,
        headers: { Upgrade: "websocket" },
      });
    }
    if (request.headers.get("X-Pix-Protocol") !== SUPPORTED_PROTOCOL) {
      return new Response("unsupported protocol version", { status: 400 });
    }
    const role = request.headers.get("X-Pix-Role");
    if (role !== "host" && role !== "client") {
      return new Response("invalid role", { status: 400 });
    }
    const proof = request.headers.get("X-Pix-Join-Proof") ?? "";
    if (!PROOF_PATTERN.test(proof)) {
      return new Response("invalid join proof", { status: 400 });
    }

    const channelId = match[1] ?? "";
    if (!(await channelAllowed(env, channelId))) {
      return new Response("channel not registered", { status: 403 });
    }

    const id = env.RELAY_CHANNEL.idFromName(channelId);
    return env.RELAY_CHANNEL.get(id).fetch(request);
  },
} satisfies ExportedHandler<Env>;

function registryStub(env: Env): DurableObjectStub {
  return env.REGISTRY.get(env.REGISTRY.idFromName(REGISTRY_STUB_NAME));
}

async function channelAllowed(env: Env, channelId: string): Promise<boolean> {
  const response = await registryStub(env).fetch(`https://registry.internal/check/${channelId}`);
  if (!response.ok) {
    // Fail closed: registry errors must not open the gate.
    return false;
  }
  const body = (await response.json()) as { allowed?: boolean };
  return body.allowed === true;
}

function secureEqual(a: string, b: string): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let mismatch = 0;
  for (let index = 0; index < a.length; index += 1) {
    mismatch |= a.charCodeAt(index) ^ b.charCodeAt(index);
  }
  return mismatch === 0;
}

async function handleAdmin(request: Request, env: Env): Promise<Response> {
  const expected = `Bearer ${env.ADMIN_TOKEN}`;
  const actual = request.headers.get("Authorization") ?? "";
  if (env.ADMIN_TOKEN === undefined || !secureEqual(actual, expected)) {
    return new Response("unauthorized", { status: 401 });
  }

  const url = new URL(request.url);
  const stub = registryStub(env);

  // POST /_admin/register   body: {"channelId": "<64 hex>"}
  if (request.method === "POST" && url.pathname === "/_admin/register") {
    return stub.fetch("https://registry.internal/allow", {
      method: "POST",
      body: await request.text(),
      headers: { "content-type": "application/json" },
    });
  }

  // DELETE /_admin/register/<channelId>
  if (request.method === "DELETE" && url.pathname.startsWith("/_admin/register/")) {
    const channelId = url.pathname.slice("/_admin/register/".length);
    if (!/^[0-9a-f]{64}$/.test(channelId)) {
      return Response.json({ ok: false, error: "invalid channel id" }, { status: 400 });
    }
    return stub.fetch(`https://registry.internal/allow/${channelId}`, { method: "DELETE" });
  }

  // POST /_admin/open   body: {"seconds": 120}   临时开放配对窗口（自动过期）
  if (request.method === "POST" && url.pathname === "/_admin/open") {
    return stub.fetch("https://registry.internal/open", {
      method: "POST",
      body: await request.text(),
      headers: { "content-type": "application/json" },
    });
  }

  // DELETE /_admin/open   立即关闭开放窗口
  if (request.method === "DELETE" && url.pathname === "/_admin/open") {
    return stub.fetch("https://registry.internal/open", { method: "DELETE" });
  }

  // GET /_admin/status   开放窗口 + 白名单状态
  if (request.method === "GET" && url.pathname === "/_admin/status") {
    return stub.fetch("https://registry.internal/status");
  }

  // GET /_admin/channels
  if (request.method === "GET" && url.pathname === "/_admin/channels") {
    return stub.fetch("https://registry.internal/list");
  }

  return new Response("not found", { status: 404 });
}
