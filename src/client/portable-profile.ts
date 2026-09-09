import { createHash } from "node:crypto";
import { z } from "zod";
import { validateConfigCandidate } from "../config";
import { getLoginStatus } from "../oauth";
import { isValidProviderName } from "../config/provider-name";
import { providerUsesKeyAuthOverride, resolveProviderApiKey } from "../providers/key-store";
import { getProviderRegistryEntry, providerMatchesRegistryTransport } from "../providers/registry";
import type { OcxConfig, OcxProviderConfig } from "../types";

export const PORTABLE_PROFILE_SCHEMA = "opencodex-portable-profile" as const;
export const PORTABLE_PROFILE_VERSION = 1 as const;
export const MAX_PORTABLE_PROFILE_BYTES = 1024 * 1024;

const boundedString = z.string().min(1).max(512).refine(value => !/[\u0000-\u001f\u007f]/.test(value), {
  message: "must not contain control characters",
});
const safeMapKey = boundedString.refine(value => value !== "__proto__" && value !== "prototype" && value !== "constructor", {
  message: "reserved object key is not allowed",
});
const providerName = safeMapKey.refine(isValidProviderName, { message: "invalid provider name" });
const selectorArray = z.array(boundedString).max(256);
const stringMap = z.record(safeMapKey, boundedString).refine(value => Object.keys(value).length <= 512, {
  message: "must contain at most 512 entries",
});
const stringArrayMap = z.record(safeMapKey, selectorArray).refine(value => Object.keys(value).length <= 256, {
  message: "must contain at most 256 entries",
});

const providerPolicySchema = z.object({
  alias: boundedString.optional(),
  modelAliases: stringMap.optional(),
  modelDisplayNames: stringMap.optional(),
  defaultAliases: z.boolean().optional(),
  defaultModel: boundedString.optional(),
  selectedModels: selectorArray.optional(),
  pinnedReasoningEffort: boundedString.optional(),
  modelPinnedReasoningEfforts: stringMap.optional(),
  codexToolMode: z.enum(["code_mode_only", "shell"]).optional(),
}).strict();

const portablePolicySchema = z.object({
  defaultProvider: providerName,
  defaultModelAliases: z.boolean().optional(),
  fastRows: z.boolean().optional(),
  ultraFastTier: z.boolean().optional(),
  fastMode: z.boolean().optional(),
  multiAgentMode: z.enum(["v1", "default", "v2"]).optional(),
  keepNativeChatGptOnV1: z.boolean().optional(),
  multiAgentGuidanceEnabled: z.boolean().optional(),
  subagentModels: selectorArray.max(5).optional(),
  subagentModelFallback: selectorArray.optional(),
  subagentModelFallbackByModel: stringArrayMap.optional(),
  subagentModelFallbackPollMs: z.number().int().min(1_000).max(3_600_000).optional(),
  injectionModel: boundedString.optional(),
  syncCodexSubagentDefaults: z.boolean().optional(),
  injectionEffort: boundedString.optional(),
  effortCap: boundedString.optional(),
  subagentEffortCap: boundedString.optional(),
  modelPinnedEfforts: stringMap.optional(),
  modelPickerOrder: selectorArray.optional(),
  modelPickerOrderMode: z.enum(["alphabetical", "provider", "most-used"]).optional(),
  disabledModels: selectorArray.optional(),
  blockedModelRedirects: stringMap.optional(),
  providers: z.record(providerName, providerPolicySchema).refine(value => Object.keys(value).length <= 256, {
    message: "must contain at most 256 providers",
  }),
}).strict();

const portableProfileSchema = z.object({
  schema: z.literal(PORTABLE_PROFILE_SCHEMA),
  version: z.literal(PORTABLE_PROFILE_VERSION),
  generatedAt: z.string().datetime({ offset: true }),
  policy: portablePolicySchema,
}).strict();

export type PortableProfileV1 = z.infer<typeof portableProfileSchema>;
export type PortablePolicyV1 = PortableProfileV1["policy"];

export const PORTABLE_TOP_LEVEL_POLICY_FIELDS = [
  "defaultProvider",
  "defaultModelAliases",
  "fastRows",
  "ultraFastTier",
  "fastMode",
  "multiAgentMode",
  "keepNativeChatGptOnV1",
  "multiAgentGuidanceEnabled",
  "subagentModels",
  "subagentModelFallback",
  "subagentModelFallbackByModel",
  "subagentModelFallbackPollMs",
  "injectionModel",
  "syncCodexSubagentDefaults",
  "injectionEffort",
  "effortCap",
  "subagentEffortCap",
  "modelPinnedEfforts",
  "modelPickerOrder",
  "modelPickerOrderMode",
  "disabledModels",
  "blockedModelRedirects",
] as const satisfies readonly (keyof PortablePolicyV1 & keyof OcxConfig)[];

export const PORTABLE_CONFIG_POLICY_FIELDS = PORTABLE_TOP_LEVEL_POLICY_FIELDS;

export const PORTABLE_PROVIDER_POLICY_FIELDS = [
  "alias",
  "modelAliases",
  "modelDisplayNames",
  "defaultAliases",
  "defaultModel",
  "selectedModels",
  "pinnedReasoningEffort",
  "modelPinnedReasoningEfforts",
  "codexToolMode",
] as const satisfies readonly (keyof PortablePolicyV1["providers"][string] & keyof OcxProviderConfig)[];

function clone<T>(value: T): T {
  return structuredClone(value);
}

function hasOwn(value: object, key: PropertyKey): boolean {
  return Object.prototype.hasOwnProperty.call(value, key);
}

function serializedBytes(value: unknown): number {
  try {
    const serialized = JSON.stringify(value);
    return serialized === undefined ? 0 : new TextEncoder().encode(serialized).byteLength;
  } catch {
    throw new Error("portable_profile_invalid: value is not serializable");
  }
}

function assertSafeInputTree(value: unknown, seen = new WeakSet<object>()): void {
  if (!value || typeof value !== "object") return;
  if (seen.has(value)) throw new Error("portable_profile_invalid: cyclic value");
  seen.add(value);
  if (!Array.isArray(value)) {
    const prototype = Object.getPrototypeOf(value);
    if (prototype !== Object.prototype && prototype !== null) {
      throw new Error("portable_profile_invalid: non-plain object");
    }
  }
  for (const [key, child] of Object.entries(value)) {
    if (key === "__proto__" || key === "prototype" || key === "constructor") {
      throw new Error(`portable_profile_invalid at ${key}: reserved object key is not allowed`);
    }
    assertSafeInputTree(child, seen);
  }
}

function profileError(error: z.ZodError): Error {
  const issue = error.issues[0];
  const path = issue?.path.length ? ` at ${issue.path.join(".")}` : "";
  return new Error(`portable_profile_invalid${path}: ${issue?.message ?? "schema validation failed"}`);
}

export function parsePortableProfile(value: unknown): PortableProfileV1 {
  assertSafeInputTree(value);
  if (serializedBytes(value) > MAX_PORTABLE_PROFILE_BYTES) throw new Error("portable_profile_too_large");
  const parsed = portableProfileSchema.safeParse(value);
  if (!parsed.success) throw profileError(parsed.error);
  return parsed.data;
}

/**
 * Build the complete portable projection. Every field is named here deliberately: credentials,
 * accounts, provider destinations, topology, paths, caches, runtime state, usage, and ingress are
 * absent by construction. Unknown future config fields stay local until this allowlist is reviewed.
 */
export function createPortableProfile(config: OcxConfig, now = new Date()): PortableProfileV1 {
  const policy: Record<string, unknown> = { providers: Object.create(null) as Record<string, unknown> };
  for (const field of PORTABLE_TOP_LEVEL_POLICY_FIELDS) {
    if (config[field] !== undefined) policy[field] = clone(config[field]);
  }
  const providers = policy.providers as Record<string, unknown>;
  for (const [name, provider] of Object.entries(config.providers)) {
    const portable: Record<string, unknown> = {};
    for (const field of PORTABLE_PROVIDER_POLICY_FIELDS) {
      if (provider[field] !== undefined) portable[field] = clone(provider[field]);
    }
    if (Object.keys(portable).length > 0) providers[name] = portable;
  }
  return parsePortableProfile({
    schema: PORTABLE_PROFILE_SCHEMA,
    version: PORTABLE_PROFILE_VERSION,
    generatedAt: now.toISOString(),
    policy,
  });
}

export interface PortableProfileDiffEntry {
  path: string;
  target:
    | { scope: "config"; field: typeof PORTABLE_CONFIG_POLICY_FIELDS[number] }
    | { scope: "provider"; provider: string; field: typeof PORTABLE_PROVIDER_POLICY_FIELDS[number] };
  beforePresent: boolean;
  before?: unknown;
  afterPresent: boolean;
  after?: unknown;
}

export interface PortableProfileMergePlan {
  config: OcxConfig;
  diff: PortableProfileDiffEntry[];
  warnings: string[];
  sourceFingerprint: string;
}

export interface PortableCompatibilityDeps {
  providerCredentialAvailable?: (name: string, provider: OcxProviderConfig) => boolean;
}

function defaultProviderCredentialAvailable(name: string, provider: OcxProviderConfig): boolean {
  if (provider.disabled === true) return false;
  if (provider.authMode === "local" || provider.keyOptional === true) return true;
  const registry = getProviderRegistryEntry(name);
  if (registry && providerMatchesRegistryTransport(name, provider)) {
    if (registry.authKind === "forward") return true;
    if (registry.authKind === "oauth"
      && !providerUsesKeyAuthOverride(registry, provider, resolveProviderApiKey(provider.apiKey))) {
      return getLoginStatus(name).loggedIn;
    }
  }
  if (provider.authMode === "oauth") return getLoginStatus(name).loggedIn;
  if (provider.authMode === "forward") return true;
  return Boolean(resolveProviderApiKey(provider.apiKey)?.trim());
}

function providerAndModel(selector: string): { provider: string; model: string } | null {
  const slash = selector.indexOf("/");
  if (slash <= 0 || slash === selector.length - 1) return null;
  return { provider: selector.slice(0, slash), model: selector.slice(slash + 1) };
}

function referencedSelectors(policy: PortablePolicyV1): string[] {
  const selectors = [
    ...(policy.subagentModels ?? []),
    ...(policy.subagentModelFallback ?? []),
    ...Object.keys(policy.subagentModelFallbackByModel ?? {}),
    ...Object.values(policy.subagentModelFallbackByModel ?? {}).flat(),
    ...(policy.injectionModel ? [policy.injectionModel] : []),
    ...(policy.modelPickerOrder ?? []),
    ...Object.keys(policy.modelPinnedEfforts ?? {}),
    ...Object.keys(policy.blockedModelRedirects ?? {}),
    ...Object.values(policy.blockedModelRedirects ?? {}),
  ];
  for (const [provider, settings] of Object.entries(policy.providers)) {
    for (const model of settings.selectedModels ?? []) selectors.push(`${provider}/${model}`);
    if (settings.defaultModel) selectors.push(`${provider}/${settings.defaultModel}`);
    // modelAliases is native model id -> request alias. The key names the model whose
    // availability matters; the value is presentation-only and need not exist upstream.
    for (const model of Object.keys(settings.modelAliases ?? {})) selectors.push(`${provider}/${model}`);
    for (const model of Object.keys(settings.modelDisplayNames ?? {})) selectors.push(`${provider}/${model}`);
    for (const model of Object.keys(settings.modelPinnedReasoningEfforts ?? {})) selectors.push(`${provider}/${model}`);
  }
  return [...new Set(selectors)];
}

function knownProviderModels(config: OcxConfig, providerName: string): Set<string> {
  const provider = config.providers[providerName];
  return new Set([
    ...(provider?.models ?? []),
    ...(provider?.selectedModels ?? []),
    ...(provider?.defaultModel ? [provider.defaultModel] : []),
    ...config.customModels?.filter(model => model.provider === providerName).map(model => model.modelId) ?? [],
  ]);
}

export function validatePortableProfileCompatibility(
  config: OcxConfig,
  profile: PortableProfileV1,
  deps: PortableCompatibilityDeps = {},
): string[] {
  const credentialAvailable = deps.providerCredentialAvailable ?? defaultProviderCredentialAvailable;
  const warnings: string[] = [];
  const requiredProviders = new Set([profile.policy.defaultProvider, ...Object.keys(profile.policy.providers)]);
  for (const selector of referencedSelectors(profile.policy)) {
    const parsed = providerAndModel(selector);
    if (parsed) requiredProviders.add(parsed.provider);
  }
  for (const name of requiredProviders) {
    const provider = config.providers[name];
    if (!provider) throw new Error(`portable_profile_missing_provider:${name}`);
    if (!credentialAvailable(name, provider)) throw new Error(`portable_profile_provider_auth_unavailable:${name}`);
  }
  for (const selector of referencedSelectors(profile.policy)) {
    const parsed = providerAndModel(selector);
    if (!parsed) continue;
    const provider = config.providers[parsed.provider];
    if (!provider) continue;
    const known = knownProviderModels(config, parsed.provider);
    if (known.has(parsed.model)) continue;
    if (provider.liveModels === false) throw new Error(`portable_profile_missing_model:${selector}`);
    warnings.push(`Model ${selector} is not in the local static catalog; local live discovery must confirm it during sync.`);
  }
  return warnings;
}

function same(left: unknown, right: unknown): boolean {
  return JSON.stringify(left) === JSON.stringify(right);
}

function recordDiff(
  diff: PortableProfileDiffEntry[],
  path: string,
  target: PortableProfileDiffEntry["target"],
  beforePresent: boolean,
  before: unknown,
  afterPresent: boolean,
  after: unknown,
): void {
  if (same(before, after)) return;
  diff.push({
    path,
    target,
    beforePresent,
    ...(beforePresent ? { before: clone(before) } : {}),
    afterPresent,
    ...(afterPresent ? { after: clone(after) } : {}),
  });
}

export function planPortableProfileMerge(
  local: OcxConfig,
  profileInput: PortableProfileV1 | unknown,
  deps: PortableCompatibilityDeps = {},
): PortableProfileMergePlan {
  const profile = parsePortableProfile(profileInput);
  const warnings = validatePortableProfileCompatibility(local, profile, deps);
  const next = clone(local);
  const diff: PortableProfileDiffEntry[] = [];
  for (const field of PORTABLE_TOP_LEVEL_POLICY_FIELDS) {
    if (!hasOwn(profile.policy, field)) continue;
    recordDiff(diff, field, { scope: "config", field }, hasOwn(next, field), next[field], true, profile.policy[field]);
    Object.assign(next, { [field]: clone(profile.policy[field]) });
  }
  for (const [name, settings] of Object.entries(profile.policy.providers)) {
    const provider = next.providers[name]!;
    for (const field of PORTABLE_PROVIDER_POLICY_FIELDS) {
      if (!hasOwn(settings, field)) continue;
      recordDiff(diff, `providers.${name}.${field}`, { scope: "provider", provider: name, field }, hasOwn(provider, field), provider[field], true, settings[field]);
      Object.assign(provider, { [field]: clone(settings[field]) });
    }
  }
  const validated = validateConfigCandidate(next);
  if (!validated.ok) throw new Error(`portable_profile_merge_invalid:${validated.error}`);
  return {
    config: validated.config,
    diff,
    warnings,
    sourceFingerprint: createHash("sha256").update(JSON.stringify(profile)).digest("hex"),
  };
}

/** Apply only the fields named by a validated portable diff. */
export function applyPortableProfileDiff(
  config: OcxConfig,
  diff: readonly PortableProfileDiffEntry[],
  direction: "forward" | "rollback" = "forward",
): void {
  for (const entry of diff) {
    const present = direction === "forward" ? entry.afterPresent : entry.beforePresent;
    const value = direction === "forward" ? entry.after : entry.before;
    let target: Record<string, unknown> | undefined;
    if (entry.target.scope === "config") target = config as unknown as Record<string, unknown>;
    else {
      target = config.providers[entry.target.provider] as unknown as Record<string, unknown> | undefined;
      if (!target) throw new Error(`portable_profile_missing_provider:${entry.target.provider}`);
    }
    const field = entry.target.field;
    if (present) target[field] = clone(value);
    else delete target[field];
  }
  const validated = validateConfigCandidate(config);
  if (!validated.ok) throw new Error(`portable_profile_merge_invalid:${validated.error}`);
}

/** Stable ownership fingerprint over portable fields only; never includes credentials or topology. */
export function portablePolicyFingerprint(config: OcxConfig): string {
  return createHash("sha256").update(JSON.stringify(createPortableProfile(config, new Date(0)).policy)).digest("hex");
}
