import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { getDefaultConfig, loadConfig, mutatePersistedConfig, saveConfig, setPersistedConfigMutationBeforeCommitForTests } from "../../src/config";
import { createPortableProfile } from "../../src/client/portable-profile";
import { findManualVoiceSettings, rollbackSwitchLocal, switchConnectedClientToLocal } from "../../src/client/switch-local";
import { handleSwitchCommand } from "../../src/cli/switch";
import type { OcxClientConnectionConfig, OcxConfig } from "../../src/types";
import { removeTreeWithRetry } from "../helpers/remove-tree";

let root = "";
let previousHome: string | undefined;
const token = "ocx_data_test_token";
const tokenFingerprint = createHash("sha256").update(token).digest("hex");

function connection(): OcxClientConnectionConfig {
  return {
    serverUrl: "https://hub.example.test",
    managementUrl: "https://hub.example.test",
    managementTransport: "direct",
    selectedClients: ["codex"],
    tokenEnv: "OPENCODEX_API_AUTH_TOKEN",
    apiKeyId: "client-a",
    tokenFingerprint,
    protocolVersion: 1,
    connectedAt: "2026-09-09T00:00:00.000Z",
  };
}

function localConfig(): OcxConfig {
  const value = getDefaultConfig();
  value.providers = { openai: { adapter: "openai-responses", baseUrl: "https://local.test/v1", apiKey: "LOCAL_SECRET", models: ["gpt-a", "gpt-b"] } };
  value.defaultProvider = "openai";
  value.runtimeRole = "client";
  value.client = connection();
  value.fastMode = false;
  return value;
}

function hubProfile() {
  const hub = localConfig();
  delete hub.client;
  hub.runtimeRole = "hub";
  hub.fastMode = true;
  hub.subagentModels = ["openai/gpt-b"];
  hub.providers.openai!.selectedModels = ["gpt-b"];
  return createPortableProfile(hub, new Date("2026-09-09T01:00:00.000Z"));
}

beforeEach(() => {
  previousHome = process.env.OPENCODEX_HOME;
  root = mkdtempSync(join(tmpdir(), "ocx-switch-local-"));
  process.env.OPENCODEX_HOME = root;
  mkdirSync(root, { recursive: true });
  saveConfig(localConfig());
  writeFileSync(join(root, "service-api-token"), `${token}\n`, { mode: 0o600 });
});

afterEach(() => {
  setPersistedConfigMutationBeforeCommitForTests(null);
  if (previousHome === undefined) delete process.env.OPENCODEX_HOME;
  else process.env.OPENCODEX_HOME = previousHome;
  removeTreeWithRetry(root);
});

function deps(overrides: Record<string, unknown> = {}) {
  return {
    downloadProfile: async () => hubProfile(),
    assertConnectionUnchanged: () => {},
    listActiveAppServers: () => [],
    readOwnedVoiceWsValue: () => null,
    readCodexConfig: () => null,
    disconnect: async () => {
      const outcome = mutatePersistedConfig(config => {
        delete config.client;
        delete config.runtimeRole;
        return { changed: true, value: undefined };
      });
      expect(outcome.status).toBe("committed");
      return { restored: true, tokenRemoved: true, catalogRemoved: true, catalogRestored: false, apiKeyId: "client-a", restartRequired: false };
    },
    syncCodex: async () => ({ status: "applied", ok: true, added: 1, catalogPath: null, catalogExists: true, catalogWritten: true, cacheSynced: true, message: "synced" } as const),
    now: () => new Date("2026-09-09T02:00:00.000Z"),
    operationId: () => "00000000-0000-4000-8000-000000000001",
    receiptPath: join(root, "switch-local-receipt.json"),
    switchLockPath: join(root, "switch-local.lock.sqlite"),
    ...overrides,
  };
}

describe("ocx switch local transaction", () => {
  test("CLI requires explicit confirmation for every mutation", async () => {
    let downloaded = false;
    const previousError = console.error;
    console.error = () => {};
    try {
      expect(await handleSwitchCommand(["local"], {
        downloadProfile: async () => { downloaded = true; return hubProfile(); },
      })).toBe(2);
    } finally {
      console.error = previousError;
    }
    expect(downloaded).toBe(false);
  });

  test("dry-run fetches and validates but makes no changes", async () => {
    const before = readFileSync(join(root, "config.json"), "utf8");
    let disconnected = false;
    const result = await switchConnectedClientToLocal({ dryRun: true }, deps({ disconnect: async () => { disconnected = true; throw new Error("unexpected"); } }));
    expect(result.changed).toBe(true);
    expect(result.diff.map(entry => entry.path)).toContain("fastMode");
    expect(disconnected).toBe(false);
    expect(readFileSync(join(root, "config.json"), "utf8")).toBe(before);
    expect(existsSync(join(root, "switch-local-receipt.json"))).toBe(false);
    expect(existsSync(join(root, "switch-local.lock.sqlite"))).toBe(false);
  });

  test("fetches profile before disconnect, preserves local secret, writes receipt and does not restart active work", async () => {
    const events: string[] = [];
    const result = await switchConnectedClientToLocal({}, deps({
      downloadProfile: async () => { events.push("fetch"); return hubProfile(); },
      disconnect: async (...args: unknown[]) => { events.push("disconnect"); return await (deps().disconnect as (...input: unknown[]) => Promise<unknown>)(...args); },
      listActiveAppServers: () => [{ pid: 42, commandLine: "codex app-server" }],
    }) as ReturnType<typeof deps>);
    expect(events).toEqual(["fetch", "disconnect"]);
    expect(loadConfig().providers.openai!.apiKey).toBe("LOCAL_SECRET");
    expect(loadConfig().fastMode).toBe(true);
    expect(result.activeAppServerPids).toEqual([42]);
    expect(result.restartRequired).toBe(true);
    const receipt = JSON.parse(readFileSync(result.receiptPath!, "utf8"));
    expect(receipt.phase).toBe("complete");
    expect(JSON.stringify(receipt)).not.toContain("LOCAL_SECRET");
    expect(JSON.stringify(receipt)).not.toContain(token);
  });

  test("unreachable hub fails before any local mutation", async () => {
    const before = readFileSync(join(root, "config.json"), "utf8");
    await expect(switchConnectedClientToLocal({}, deps({ downloadProfile: async () => { throw new Error("unreachable"); } })))
      .rejects.toThrow("unreachable");
    expect(readFileSync(join(root, "config.json"), "utf8")).toBe(before);
  });

  test("invalid profile fails before disconnect or receipt creation", async () => {
    const before = readFileSync(join(root, "config.json"), "utf8");
    let disconnected = false;
    await expect(switchConnectedClientToLocal({}, deps({
      downloadProfile: async () => ({ ...hubProfile(), policy: { ...hubProfile().policy, unknown: true } }),
      disconnect: async () => { disconnected = true; throw new Error("unexpected"); },
    }) as ReturnType<typeof deps>)).rejects.toThrow("portable_profile_invalid");
    expect(disconnected).toBe(false);
    expect(readFileSync(join(root, "config.json"), "utf8")).toBe(before);
  });

  test("native multi-agent mismatch fails before disconnect and preserves native config", async () => {
    const profile = hubProfile();
    profile.policy.multiAgentMode = "v2";
    let disconnected = false;
    await expect(switchConnectedClientToLocal({}, deps({
      downloadProfile: async () => profile,
      readCodexConfig: () => "[features]\nmulti_agent_v2 = false\n",
      disconnect: async () => { disconnected = true; throw new Error("unexpected"); },
    }) as ReturnType<typeof deps>)).rejects.toThrow("portable_profile_native_v2_mismatch:expected_enabled");
    expect(disconnected).toBe(false);
    expect(readFileSync(join(root, "config.json"), "utf8")).toContain("LOCAL_SECRET");
  });

  test("concurrent local config edit aborts without disconnect", async () => {
    let disconnected = false;
    await expect(switchConnectedClientToLocal({}, deps({
      planMerge: (config: OcxConfig, profile: unknown, profileDeps: unknown) => {
        const { planPortableProfileMerge } = require("../../src/client/portable-profile");
        const plan = planPortableProfileMerge(config, profile, { providerCredentialAvailable: () => true });
        if (config.client) config.fastMode = true;
        return plan;
      },
      disconnect: async () => { disconnected = true; throw new Error("unexpected"); },
    }) as ReturnType<typeof deps>)).rejects.toThrow("switch_local_config_changed");
    expect(disconnected).toBe(false);
  });

  test("a second confirmed switch cannot race the first operation", async () => {
    let started!: () => void;
    let release!: () => void;
    const didStart = new Promise<void>(resolve => { started = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    const first = switchConnectedClientToLocal({}, deps({
      downloadProfile: async () => { started(); await gate; return hubProfile(); },
    }));
    await didStart;
    await expect(switchConnectedClientToLocal({}, deps())).rejects.toThrow("client_lifecycle_busy");
    release();
    await first;
  });

  test("rebases a concurrent non-portable local edit and preserves it", async () => {
    setPersistedConfigMutationBeforeCommitForTests(() => {
      const current = JSON.parse(readFileSync(join(root, "config.json"), "utf8"));
      current.port = 19191;
      writeFileSync(join(root, "config.json"), JSON.stringify(current, null, 2));
    });
    await switchConnectedClientToLocal({}, deps());
    expect(loadConfig().port).toBe(19191);
    expect(loadConfig().fastMode).toBe(true);
  });

  test("disconnect failure rolls portable policy back and records failure", async () => {
    await expect(switchConnectedClientToLocal({}, deps({ disconnect: async () => { throw new Error("disconnect refused api_key=DO_NOT_PERSIST"); } })))
      .rejects.toThrow("disconnect refused");
    expect(loadConfig().fastMode).toBe(false);
    const receipt = readFileSync(join(root, "switch-local-receipt.json"), "utf8");
    expect(JSON.parse(receipt).phase).toBe("failed");
    expect(receipt).not.toContain("DO_NOT_PERSIST");
  });

  test("failed local integration regeneration is terminal and honestly receipted", async () => {
    await expect(switchConnectedClientToLocal({}, deps({
      syncCodex: async () => ({ status: "refused", ok: false, added: 0, catalogPath: null, catalogExists: false, catalogWritten: false, cacheSynced: false, message: "provider auth unavailable" }),
    }) as ReturnType<typeof deps>)).rejects.toThrow("switch_local_integration_regeneration_failed");
    const receipt = JSON.parse(readFileSync(join(root, "switch-local-receipt.json"), "utf8"));
    expect(receipt.phase).toBe("failed");
    expect(loadConfig().runtimeRole).not.toBe("client");
  });

  test("resumes from a secure receipt after disconnect already removed the hub credential", async () => {
    await switchConnectedClientToLocal({}, deps());
    const receiptPath = join(root, "switch-local-receipt.json");
    const receipt = JSON.parse(readFileSync(receiptPath, "utf8"));
    receipt.phase = "profile_merged";
    writeFileSync(receiptPath, `${JSON.stringify(receipt, null, 2)}\n`, { mode: 0o600 });
    let downloaded = false;
    const result = await switchConnectedClientToLocal({}, deps({
      downloadProfile: async () => { downloaded = true; throw new Error("credential should not be needed"); },
    }));
    expect(downloaded).toBe(false);
    expect(result.integration?.ok).toBe(true);
    expect(JSON.parse(readFileSync(receiptPath, "utf8")).phase).toBe("complete");
  });

  test("explicit rollback restores policy but preserves later credential refresh", async () => {
    await switchConnectedClientToLocal({}, deps());
    const current = loadConfig();
    current.providers.openai!.apiKey = "REFRESHED_SECRET";
    saveConfig(current);
    const result = await rollbackSwitchLocal(deps());
    expect(result.changed).toBe(true);
    expect(loadConfig().fastMode).toBe(false);
    expect(loadConfig().providers.openai!.apiKey).toBe("REFRESHED_SECRET");
  });

  test("reports manual port 10111 voice overrides and never deletes them", () => {
    const content = 'experimental_realtime_ws_base_url = "http://127.0.0.1:10111/v1"\nexperimental_realtime_webrtc_call_base_url = "http://127.0.0.1:10111/v1"\n';
    expect(findManualVoiceSettings(content, null)).toHaveLength(2);
    expect(findManualVoiceSettings(content, "http://127.0.0.1:10111/v1")).toEqual([
      "experimental_realtime_webrtc_call_base_url",
    ]);
  });
});
