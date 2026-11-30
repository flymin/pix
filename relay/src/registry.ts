// Self-host addition: allowlist registry for relay channels.
//
// A singleton Durable Object holding the set of channel ids permitted to
// open. The Worker gates every join on this registry, so arbitrary channel
// creation by third parties is rejected (403) before reaching RelayChannel.
// The original per-channel proof pinning in RelayChannel is unchanged and
// remains the per-channel gate.

import { DurableObject } from "cloudflare:workers";

const REGISTRY_PREFIX = "chan:";
const OPEN_UNTIL_KEY = "open_until";
const MAX_OPEN_SECONDS = 600;

export class Registry extends DurableObject {
  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);

    // Temporary gate opening for interactive pairing (auto-expires).
    if (request.method === "POST" && url.pathname === "/open") {
      let body: { seconds?: number };
      try {
        body = (await request.json()) as { seconds?: number };
      } catch {
        return Response.json({ ok: false, error: "invalid json" }, { status: 400 });
      }
      const seconds = Math.min(Math.max(Math.floor(body.seconds ?? 120), 1), MAX_OPEN_SECONDS);
      const openUntil = Date.now() + seconds * 1000;
      await this.ctx.storage.put(OPEN_UNTIL_KEY, openUntil);
      this.log(`open for ${seconds}s`);
      return Response.json({ ok: true, openUntil });
    }

    if (request.method === "DELETE" && url.pathname === "/open") {
      await this.ctx.storage.delete(OPEN_UNTIL_KEY);
      this.log("closed");
      return Response.json({ ok: true });
    }

    if (request.method === "GET" && url.pathname === "/status") {
      const openUntil = (await this.ctx.storage.get<number>(OPEN_UNTIL_KEY)) ?? 0;
      return Response.json({
        open: Date.now() < openUntil,
        openUntil: openUntil || null,
      });
    }

    if (request.method === "POST" && url.pathname === "/allow") {
      let body: { channelId?: string };
      try {
        body = (await request.json()) as { channelId?: string };
      } catch {
        return Response.json({ ok: false, error: "invalid json" }, { status: 400 });
      }
      const channelId = body.channelId ?? "";
      if (!/^[0-9a-f]{64}$/.test(channelId)) {
        return Response.json({ ok: false, error: "invalid channel id" }, { status: 400 });
      }
      await this.ctx.storage.put(`${REGISTRY_PREFIX}${channelId}`, Date.now());
      this.log(`allow ${channelId.slice(0, 8)}`);
      return Response.json({ ok: true, channelId });
    }

    if (request.method === "DELETE" && url.pathname.startsWith("/allow/")) {
      const channelId = url.pathname.slice("/allow/".length);
      const removed = await this.ctx.storage.delete(`${REGISTRY_PREFIX}${channelId}`);
      return Response.json({ ok: true, removed });
    }

    // Gate check: allowlisted, or the interactive-pairing window is open.
    if (request.method === "GET" && url.pathname.startsWith("/check/")) {
      const channelId = url.pathname.slice("/check/".length);
      const value = await this.ctx.storage.get(`${REGISTRY_PREFIX}${channelId}`);
      if (value !== undefined) {
        return Response.json({ allowed: true, reason: "allowlisted" });
      }
      const openUntil = (await this.ctx.storage.get<number>(OPEN_UNTIL_KEY)) ?? 0;
      return Response.json({ allowed: Date.now() < openUntil, reason: "open_window" });
    }

    if (request.method === "GET" && url.pathname === "/list") {
      const entries = await this.ctx.storage.list({ prefix: REGISTRY_PREFIX });
      return Response.json({
        channels: [...entries.keys()].map((key) => key.slice(REGISTRY_PREFIX.length)),
      });
    }

    return new Response("not found", { status: 404 });
  }

  private log(message: string): void {
    console.log(JSON.stringify({ event: "registry", detail: message }));
  }
}
