import { describe, expect, test } from "bun:test";
import { getDefaultConfig } from "../../src/config";
import { downloadPortableProfile, HubClientError } from "../../src/client/hub-client";
import {
  applyPortableProfileDiff,
  createPortableProfile,
  parsePortableProfile,
  planPortableProfileMerge,
  portablePolicyFingerprint,
} from "../../src/client/portable-profile";
import type { OcxConfig } from "../../src/types";

function config(): OcxConfig {
  const value = getDefaultConfig();
  value.providers = {
    openai: {
      adapter: "openai-responses",
      baseUrl: "https://local.example.test/v1",
      apiKey: "LOCAL_PROVIDER_SECRET",
      models: ["gpt-local"],
      selectedModels: ["gpt-local"],
    },
  };
  value.defaultProvider = "openai";
  value.adminToken = "LOCAL_ADMIN_SECRET";
  value.apiKeys = [{ id: "client-a", name: "client", key: "LOCAL_CLIENT_SECRET", createdAt: "2026-09-09T00:00:00.000Z" }];
  value.codexAccounts = [{ id: "account-a", accessToken: "LOCAL_ACCOUNT_SECRET", accountId: "acct", addedAt: "2026-09-09T00:00:00.000Z" }];
  value.port = 10199;
  value.hostname = "127.0.0.1";
  value.runtimeRole = "standalone";
  value.subagentModels = ["openai/gpt-local"];
  value.customModels = [{
    id: "local-model-record",
    provider: "openai",
    modelId: "gpt-local",
    displayName: "Local custom record",
    addedAt: "2026-09-09T00:00:00.000Z",
  }];
  return value;
}

describe("portable profile boundary", () => {
  test("exports only allowlisted policy and excludes local secrets and topology", () => {
    const local = config();
    const profile = createPortableProfile(local, new Date("2026-09-09T12:00:00.000Z"));
    const serialized = JSON.stringify(profile);
    for (const secret of ["LOCAL_PROVIDER_SECRET", "LOCAL_ADMIN_SECRET", "LOCAL_CLIENT_SECRET", "LOCAL_ACCOUNT_SECRET", "local.example.test", "10199", "local-model-record"]) {
      expect(serialized).not.toContain(secret);
    }
    expect(profile.policy.subagentModels).toEqual(["openai/gpt-local"]);
    expect(profile.policy.defaultProvider).toBe("openai");
    expect(profile.policy.providers.openai?.selectedModels).toEqual(["gpt-local"]);
  });

  test("strictly rejects unknown fields at every nested portable boundary", () => {
    const valid = createPortableProfile(config());
    expect(() => parsePortableProfile({ ...valid, accessToken: "secret" })).toThrow(/portable_profile_invalid/);
    expect(() => parsePortableProfile({ ...valid, policy: { ...valid.policy, mystery: true } })).toThrow(/portable_profile_invalid/);
    expect(() => parsePortableProfile({
      ...valid,
      policy: { ...valid.policy, providers: { openai: { selectedModels: ["gpt-local"], baseUrl: "https://hub" } } },
    })).toThrow(/portable_profile_invalid/);
    expect(() => parsePortableProfile({
      ...valid,
      policy: { ...valid.policy, customModels: [{ id: "x", provider: "openai", modelId: "gpt-local", apiKey: "secret" }] },
    })).toThrow(/portable_profile_invalid/);
    const reserved = JSON.parse(JSON.stringify(valid));
    reserved.policy.providers = JSON.parse('{"__proto__":{"selectedModels":["gpt-local"]}}');
    expect(() => parsePortableProfile(reserved)).toThrow(/portable_profile_invalid/);
  });

  test("downloads through the connected data credential and rejects authorization failure", async () => {
    const profile = createPortableProfile(config());
    let observed = "";
    const fetched = await downloadPortableProfile("https://hub.example.test/v1", "client-secret", {
      fetchImpl: async (input, init) => {
        observed = `${input} ${(new Headers(init?.headers)).get("x-opencodex-api-key")}`;
        return Response.json(profile);
      },
    });
    expect(fetched.schema).toBe("opencodex-portable-profile");
    expect(observed).toBe("https://hub.example.test/v1/portable-profile client-secret");
    await expect(downloadPortableProfile("https://hub.example.test", "client-secret", {
      fetchImpl: async () => Response.json({ error: "forbidden" }, { status: 403 }),
    })).rejects.toMatchObject({ code: "portable_profile_unauthorized" } satisfies Partial<HubClientError>);
  });

  test("merges portable policy while preserving local credentials, accounts, transport and native state", () => {
    const local = config();
    const hub = structuredClone(local);
    hub.subagentModels = ["openai/gpt-local", "openai/gpt-other"];
    hub.providers.openai!.selectedModels = ["gpt-other"];
    hub.providers.openai!.models = ["gpt-other"];
    hub.providers.openai!.apiKey = "HUB_PROVIDER_SECRET";
    hub.providers.openai!.baseUrl = "https://hub.example.test/v1";
    hub.adminToken = "HUB_ADMIN_SECRET";
    hub.port = 9000;
    const plan = planPortableProfileMerge(local, createPortableProfile(hub), {
      providerCredentialAvailable: () => true,
    });
    expect(plan.config.subagentModels).toEqual(["openai/gpt-local", "openai/gpt-other"]);
    expect(plan.config.defaultProvider).toBe("openai");
    expect(plan.config.providers.openai!.selectedModels).toEqual(["gpt-other"]);
    expect(plan.config.providers.openai!.apiKey).toBe("LOCAL_PROVIDER_SECRET");
    expect(plan.config.providers.openai!.baseUrl).toBe("https://local.example.test/v1");
    expect(plan.config.adminToken).toBe("LOCAL_ADMIN_SECRET");
    expect(plan.config.apiKeys?.[0]?.key).toBe("LOCAL_CLIENT_SECRET");
    expect(plan.config.codexAccounts?.[0]?.accessToken).toBe("LOCAL_ACCOUNT_SECRET");
    expect(plan.config.port).toBe(10199);
    expect(plan.config.customModels).toEqual(local.customModels);
  });

  test("fails closed for missing provider auth and missing static model", () => {
    const local = config();
    const profile = createPortableProfile(local);
    expect(() => planPortableProfileMerge(local, profile, { providerCredentialAvailable: () => false }))
      .toThrow("portable_profile_provider_auth_unavailable:openai");
    const missing = structuredClone(profile);
    missing.policy.defaultProvider = "missing";
    expect(() => planPortableProfileMerge(local, missing, { providerCredentialAvailable: () => true }))
      .toThrow("portable_profile_missing_provider:missing");
    missing.policy.defaultProvider = "openai";
    missing.policy.subagentModels = ["openai/gpt-missing"];
    local.providers.openai!.liveModels = false;
    expect(() => planPortableProfileMerge(local, missing, { providerCredentialAvailable: () => true }))
      .toThrow("portable_profile_missing_model:openai/gpt-missing");
  });

  test("rollback restores portable fields only and refuses ownership drift", () => {
    const local = config();
    const hub = structuredClone(local);
    hub.fastMode = true;
    hub.providers.openai!.modelDisplayNames = { "gpt-local": "Hub label" };
    const plan = planPortableProfileMerge(local, createPortableProfile(hub), { providerCredentialAvailable: () => true });
    const merged = structuredClone(local);
    applyPortableProfileDiff(merged, plan.diff);
    merged.providers.openai!.apiKey = "REFRESHED_LOCAL_SECRET";
    applyPortableProfileDiff(merged, plan.diff, "rollback");
    expect(portablePolicyFingerprint(merged)).toBe(portablePolicyFingerprint(local));
    expect(merged.providers.openai!.apiKey).toBe("REFRESHED_LOCAL_SECRET");
  });
});
