import { describe, it } from "node:test";
import { expect } from "./helpers/expect.js";
import { createApiClient } from "../src/api/index.js";
import { createAnalytics } from "../src/analytics/index.js";
import { MemoryStore, type FlagConfig } from "../src/flags/engine/index.js";
import { listServices, type OnboardApi } from "../src/onboard/steps.js";

// Regression tests for the Copilot review comments on #33 (merged with them unresolved).

describe("review feedback: URL dot segments", () => {
  it("rejects a dot segment that only resolves once trailing spaces are trimmed", () => {
    const api = createApiClient({ host: "https://dp.example.com", clientId: "id", clientSecret: "s" }) as unknown as { url(p: string): string };
    expect(() => api.url("/api/v1/projects/.. ")).toThrow(/\.\. segments/);
    expect(() => api.url("/api/v1/projects/..\t")).toThrow(/\.\. segments/);
    expect(api.url("/api/v1/projects/abc")).toBe("https://dp.example.com/api/v1/projects/abc");
  });
});

describe("review feedback: flag tombstones and versions", () => {
  const flag = (key: string, version: number): FlagConfig => ({ key, version, on: true, variations: [true], offVariation: 0, rules: [], prerequisites: [], targets: [] } as unknown as FlagConfig);

  it("keeps a deletion tombstone across a snapshot that omits the key", () => {
    const store = new MemoryStore({ flags: { a: flag("a", 4) } });
    store.replace({ flags: {} });
    // A deletion at version 5 is recorded as a tombstone; a snapshot without the key must not clear it.
    store.flags.set("a", { key: "a", version: 5, deleted: true } as FlagConfig);
    store.replace({ flags: {} });
    expect(store.getFlag("a")?.deleted).toBe(true);
    // A delayed version-4 patch must not resurrect it.
    expect(store.upsert("flag", flag("a", 4))).toBe(false);
  });

  it("refuses non-finite versions", () => {
    const store = new MemoryStore();
    expect(store.upsert("flag", flag("b", Infinity))).toBe(false);
    expect(store.upsert("flag", flag("b", 1))).toBe(true);
  });
});

describe("review feedback: analytics callbacks and state", () => {
  it("a throwing onError neither rejects flush() nor requeues a permanently rejected batch", async () => {
    let calls = 0;
    const fetch = (async () => {
      calls++;
      return new Response(null, { status: 400 });
    }) as unknown as typeof globalThis.fetch;
    const a = createAnalytics({
      writeKey: "dpa_t",
      host: "https://dp",
      fetch,
      onError: () => {
        throw new Error("callback failed");
      },
    });
    a.capture("x");
    await a.flush();
    await a.flush();
    expect(calls).toBe(1);
  });
});

describe("review feedback: onboarding display fields", () => {
  it("strips terminal control characters from service names and statuses", async () => {
    const api = (async () => ({
      services: [{ id: "s1", slug: "abc", name: "Ab\u001b[2Jc", status: "ok\u0007" }],
    })) as unknown as OnboardApi;
    const [svc] = await listServices(api, "token");
    expect(svc!.name).toBe("Ab[2Jc");
    expect(svc!.status).toBe("ok");
  });
});
