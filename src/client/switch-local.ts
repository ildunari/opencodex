import { createHash, randomUUID } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { atomicWriteFile, getConfigDir, loadConfig, mutatePersistedConfig } from "../config";
import { listCodexAppServerProcesses } from "../codex/app-server-processes";
import { getCodexHome } from "../codex/paths";
import { journaledInjectedRealtimeWsBaseUrl } from "../codex/journal";
import { syncModelsToCodex } from "../codex/sync";
import { multiAgentV2EnabledFromConfigText } from "../codex/features";
import { readServiceApiTokenState } from "../lib/service-secrets";
import { redactSecretString } from "../lib/redact";
import type { OcxClientConnectionConfig, OcxConfig } from "../types";
import { disconnectClient } from "./connect";
import { downloadPortableProfile } from "./hub-client";
import { withClientLifecycle } from "./lifecycle-lock";
import {
  applyPortableProfileDiff,
  parsePortableProfile,
  planPortableProfileMerge,
  PORTABLE_CONFIG_POLICY_FIELDS,
  PORTABLE_PROVIDER_POLICY_FIELDS,
  portablePolicyFingerprint,
  type PortableProfileDiffEntry,
  type PortableProfileV1,
} from "./portable-profile";
import { assertClientConnectionUnchanged, readClientConnectionState, sameClientConnectionOwner } from "./state";

export const SWITCH_LOCAL_RECEIPT_SCHEMA = "opencodex-switch-local-receipt" as const;
export const SWITCH_LOCAL_RECEIPT_VERSION = 1 as const;
const MAX_SWITCH_RECEIPT_BYTES = 1024 * 1024;

const diffTargetSchema = z.discriminatedUnion("scope", [
  z.object({ scope: z.literal("config"), field: z.enum(PORTABLE_CONFIG_POLICY_FIELDS) }).strict(),
  z.object({
    scope: z.literal("provider"),
    provider: z.string().min(1).max(512),
    field: z.enum(PORTABLE_PROVIDER_POLICY_FIELDS),
  }).strict(),
]);

const diffEntrySchema = z.object({
  path: z.string().min(1).max(1024),
  target: diffTargetSchema,
  beforePresent: z.boolean(),
  before: z.unknown().optional(),
  afterPresent: z.boolean(),
  after: z.unknown().optional(),
}).strict().superRefine((entry, context) => {
  const expectedPath = entry.target.scope === "config"
    ? entry.target.field
    : `providers.${entry.target.provider}.${entry.target.field}`;
  if (entry.path !== expectedPath) context.addIssue({ code: "custom", message: "diff path does not match target" });
  if (entry.beforePresent !== Object.hasOwn(entry, "before")) context.addIssue({ code: "custom", message: "before presence is inconsistent" });
  if (entry.afterPresent !== Object.hasOwn(entry, "after")) context.addIssue({ code: "custom", message: "after presence is inconsistent" });
});

const receiptSchema = z.object({
  schema: z.literal(SWITCH_LOCAL_RECEIPT_SCHEMA),
  version: z.literal(SWITCH_LOCAL_RECEIPT_VERSION),
  operationId: z.string().uuid(),
  createdAt: z.string().datetime({ offset: true }),
  updatedAt: z.string().datetime({ offset: true }),
  phase: z.enum(["prepared", "profile_merged", "disconnected", "complete", "failed", "rolled_back"]),
  sourceFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  localBeforeFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  localAfterFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  ownerFingerprint: z.string().regex(/^[a-f0-9]{64}$/),
  apiKeyId: z.string().min(1).max(512),
  diff: z.array(diffEntrySchema).max(4096),
  warnings: z.array(z.string().max(2048)).max(512),
  activeAppServerPids: z.array(z.number().int().positive()).max(1024),
  manualVoiceSettings: z.array(z.string().max(512)).max(8),
  integration: z.object({ ok: z.boolean(), status: z.string().max(128), message: z.string().max(4096) }).strict().optional(),
  failure: z.string().max(4096).optional(),
}).strict();

export type SwitchLocalReceipt = z.infer<typeof receiptSchema> & { diff: PortableProfileDiffEntry[] };

export interface SwitchLocalIntegrationResult {
  ok: boolean;
  status: string;
  message: string;
}

export interface SwitchLocalResult {
  dryRun: boolean;
  changed: boolean;
  sourceFingerprint: string;
  diff: PortableProfileDiffEntry[];
  warnings: string[];
  activeAppServerPids: number[];
  manualVoiceSettings: string[];
  restartRequired: boolean;
  openCodexRestartRequired: boolean;
  receiptPath?: string;
  integration?: SwitchLocalIntegrationResult;
}

export interface SwitchLocalDeps {
  now?: () => Date;
  operationId?: () => string;
  readConnection?: typeof readClientConnectionState;
  readToken?: typeof readServiceApiTokenState;
  downloadProfile?: typeof downloadPortableProfile;
  loadConfig?: typeof loadConfig;
  mutateConfig?: typeof mutatePersistedConfig;
  disconnect?: typeof disconnectClient;
  syncCodex?: typeof syncModelsToCodex;
  listActiveAppServers?: typeof listCodexAppServerProcesses;
  readCodexConfig?: () => string | null;
  readOwnedVoiceWsValue?: () => string | null;
  assertConnectionUnchanged?: (expected: OcxClientConnectionConfig) => void;
  planMerge?: typeof planPortableProfileMerge;
  receiptPath?: string;
  switchLockPath?: string;
}

function sha256(value: unknown): string {
  return createHash("sha256").update(typeof value === "string" ? value : JSON.stringify(value)).digest("hex");
}

function ownerFingerprint(connection: OcxClientConnectionConfig): string {
  return sha256({ serverUrl: connection.serverUrl, apiKeyId: connection.apiKeyId, connectedAt: connection.connectedAt });
}

function defaultReadCodexConfig(): string | null {
  const path = join(getCodexHome(), "config.toml");
  try { return readFileSync(path, "utf8"); } catch { return null; }
}

/** Preserve native config while refusing a portable policy it cannot currently implement. */
export function validateNativeMultiAgentCompatibility(profile: PortableProfileV1, codexConfig: string | null): void {
  const mode = profile.policy.multiAgentMode;
  if (mode !== "v1" && mode !== "v2") return;
  const nativeV2Enabled = multiAgentV2EnabledFromConfigText(codexConfig);
  const expectV2 = mode === "v2" && profile.policy.keepNativeChatGptOnV1 !== true;
  if (nativeV2Enabled !== expectV2) {
    throw new Error(`portable_profile_native_v2_mismatch:expected_${expectV2 ? "enabled" : "disabled"}`);
  }
}

/** Report loopback voice overrides left in native config; never delete user-owned lines. */
export function findManualVoiceSettings(content: string | null, ownedWsValue: string | null = null): string[] {
  if (!content) return [];
  let root: Record<string, unknown>;
  try {
    const parsed = Bun.TOML.parse(content);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return [];
    root = parsed as Record<string, unknown>;
  } catch {
    return [];
  }
  const found: string[] = [];
  for (const key of ["experimental_realtime_ws_base_url", "experimental_realtime_webrtc_call_base_url"]) {
    const value = root[key];
    if (typeof value !== "string") continue;
    let url: URL;
    try { url = new URL(value); } catch { continue; }
    const loopback = url.hostname === "127.0.0.1" || url.hostname === "localhost" || url.hostname === "::1" || url.hostname === "[::1]";
    if (loopback && url.port === "10111" && !(key === "experimental_realtime_ws_base_url" && value === ownedWsValue)) {
      found.push(key);
    }
  }
  return found;
}

function receiptSafeText(value: string, limit = 4096): string {
  return redactSecretString(value).slice(0, limit);
}

function receiptIntegration(value: SwitchLocalIntegrationResult): SwitchLocalIntegrationResult {
  return { ...value, status: receiptSafeText(value.status, 128), message: receiptSafeText(value.message) };
}

function switchReceiptPath(deps: SwitchLocalDeps): string {
  return deps.receiptPath ?? join(getConfigDir(), "switch-local-receipt.json");
}

function switchOperationLockPath(deps: SwitchLocalDeps): string {
  return deps.switchLockPath ?? join(getConfigDir(), "switch-local.lock.sqlite");
}

function readReceipt(path: string): SwitchLocalReceipt | null {
  if (!existsSync(path)) return null;
  try {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_SWITCH_RECEIPT_BYTES
      || (process.platform !== "win32" && (stat.mode & 0o077) !== 0)) {
      throw new Error("switch_local_receipt_unsafe");
    }
    const parsed = receiptSchema.safeParse(JSON.parse(readFileSync(path, "utf8")));
    if (!parsed.success) throw new Error("switch_local_receipt_invalid");
    return parsed.data as SwitchLocalReceipt;
  } catch (error) {
    if (error instanceof Error && error.message.startsWith("switch_local_receipt_")) throw error;
    throw new Error("switch_local_receipt_unsafe", { cause: error });
  }
}

function writeReceipt(path: string, receipt: SwitchLocalReceipt, expected: SwitchLocalReceipt | null): void {
  const parsed = receiptSchema.safeParse(receipt);
  if (!parsed.success) throw new Error("switch_local_receipt_invalid");
  const bytes = `${JSON.stringify(parsed.data, null, 2)}\n`;
  if (Buffer.byteLength(bytes) > MAX_SWITCH_RECEIPT_BYTES) throw new Error("switch_local_receipt_too_large");
  const expectedBytes = expected ? `${JSON.stringify(receiptSchema.parse(expected), null, 2)}\n` : null;
  const validate = () => {
    const current = readReceipt(path);
    const currentBytes = current ? `${JSON.stringify(receiptSchema.parse(current), null, 2)}\n` : null;
    if (currentBytes !== expectedBytes) throw new Error("switch_local_receipt_changed");
  };
  validate();
  atomicWriteFile(path, bytes, undefined, { validateBeforeRename: validate });
}

function receiptUpdate(receipt: SwitchLocalReceipt, phase: SwitchLocalReceipt["phase"], now: Date, fields: Partial<SwitchLocalReceipt> = {}): SwitchLocalReceipt {
  return { ...receipt, ...fields, phase, updatedAt: now.toISOString() };
}

function requireConnected(deps: SwitchLocalDeps): OcxClientConnectionConfig {
  const state = (deps.readConnection ?? readClientConnectionState)();
  if (state.kind !== "connected") throw new Error(`switch_local_requires_connected_client:${state.kind}`);
  if (state.value.pendingOperation) throw new Error("switch_local_rotation_recovery_required");
  return structuredClone(state.value);
}

function requireOwnedToken(connection: OcxClientConnectionConfig, deps: SwitchLocalDeps): string {
  const state = (deps.readToken ?? readServiceApiTokenState)();
  if (state.kind !== "present" || state.fingerprint !== connection.tokenFingerprint) {
    throw new Error(state.kind === "unsafe" ? state.reason : "switch_local_client_token_changed");
  }
  return state.token;
}

function commitProfile(
  expected: OcxConfig,
  connection: OcxClientConnectionConfig,
  profile: PortableProfileV1,
  planned: ReturnType<typeof planPortableProfileMerge>,
  deps: SwitchLocalDeps,
): "committed" | "unchanged" {
  const expectedPolicy = portablePolicyFingerprint(expected);
  const mutate = deps.mutateConfig ?? mutatePersistedConfig;
  const outcome = mutate(config => {
    if (config.runtimeRole !== "client" || !config.client || !sameClientConnectionOwner(config.client, connection)) {
      return { changed: false, value: "conflict" as const };
    }
    if (portablePolicyFingerprint(config) !== expectedPolicy) return { changed: false, value: "conflict" as const };
    const plan = (deps.planMerge ?? planPortableProfileMerge)(config, profile);
    if (plan.sourceFingerprint !== planned.sourceFingerprint) return { changed: false, value: "conflict" as const };
    applyPortableProfileDiff(config, plan.diff, "forward");
    return { changed: plan.diff.length > 0, value: plan.diff.length > 0 ? "committed" as const : "unchanged" as const };
  });
  if (outcome.status === "unavailable" || outcome.value === "conflict") throw new Error("switch_local_config_changed");
  return outcome.value;
}

function rollbackProfile(receipt: SwitchLocalReceipt, deps: SwitchLocalDeps): "committed" | "unchanged" {
  const mutate = deps.mutateConfig ?? mutatePersistedConfig;
  const outcome = mutate(config => {
    const current = portablePolicyFingerprint(config);
    if (current === receipt.localBeforeFingerprint) return { changed: false, value: "unchanged" as const };
    if (current !== receipt.localAfterFingerprint) {
      return { changed: false, value: "conflict" as const };
    }
    applyPortableProfileDiff(config, receipt.diff, "rollback");
    return { changed: receipt.diff.length > 0, value: receipt.diff.length > 0 ? "committed" as const : "unchanged" as const };
  });
  if (outcome.status === "unavailable" || outcome.value === "conflict") throw new Error("switch_local_rollback_ownership_changed");
  return outcome.value;
}

async function recoverInterruptedSwitch(
  receipt: SwitchLocalReceipt,
  path: string,
  deps: SwitchLocalDeps,
): Promise<SwitchLocalResult> {
  const now = deps.now ?? (() => new Date());
  const state = (deps.readConnection ?? readClientConnectionState)();
  if (state.kind === "connected") {
    rollbackProfile(receipt, deps);
    const recovered = receiptUpdate(receipt, "rolled_back", now(), {
      failure: receiptSafeText("interrupted switch recovered before retry"),
    });
    writeReceipt(path, recovered, receipt);
    throw new Error("switch_local_interrupted_recovered_retry");
  }
  if (state.kind !== "disconnected") throw new Error(`switch_local_interrupted_state:${state.kind}`);

  const local = (deps.loadConfig ?? loadConfig)();
  const currentFingerprint = portablePolicyFingerprint(local);
  if (currentFingerprint !== receipt.localAfterFingerprint) {
    if (currentFingerprint === receipt.localBeforeFingerprint) {
      const failed = receiptUpdate(receipt, "failed", now(), {
        failure: receiptSafeText("disconnect completed before portable policy could be confirmed"),
      });
      writeReceipt(path, failed, receipt);
      throw new Error("switch_local_interrupted_without_portable_policy");
    }
    throw new Error("switch_local_rollback_ownership_changed");
  }

  const activeAppServerPids = (deps.listActiveAppServers ?? listCodexAppServerProcesses)().map(process => process.pid);
  const manualVoiceSettings = findManualVoiceSettings((deps.readCodexConfig ?? defaultReadCodexConfig)(), null);
  const warnings = [...receipt.warnings];
  const addWarning = (message: string) => { if (!warnings.includes(message)) warnings.push(message); };
  if (activeAppServerPids.length > 0) addWarning("Active Codex app-server processes were preserved; restart manually after active work is safe to interrupt.");
  if (manualVoiceSettings.length > 0) addWarning("User-owned realtime port 10111 settings remain in restored native Codex config and were not removed.");
  let next = receiptUpdate(receipt, "disconnected", now(), { activeAppServerPids, manualVoiceSettings, warnings });
  writeReceipt(path, next, receipt);
  try {
    const synced = await (deps.syncCodex ?? syncModelsToCodex)(undefined, local, null);
    const integration = { ok: synced.ok, status: synced.status, message: synced.message };
    if (!synced.ok) throw new Error(`switch_local_integration_regeneration_failed:${synced.status}:${synced.message}`);
    const complete = receiptUpdate(next, "complete", now(), { integration: receiptIntegration(integration) });
    writeReceipt(path, complete, next);
    return {
      dryRun: false,
      changed: receipt.diff.length > 0,
      sourceFingerprint: receipt.sourceFingerprint,
      diff: receipt.diff,
      warnings,
      activeAppServerPids,
      manualVoiceSettings,
      restartRequired: activeAppServerPids.length > 0,
      openCodexRestartRequired: true,
      receiptPath: path,
      integration,
    };
  } catch (error) {
    const failure = receiptSafeText(error instanceof Error ? error.message : String(error));
    const failed = receiptUpdate(next, "failed", now(), { failure, warnings });
    try { writeReceipt(path, failed, next); } catch { /* preserve the primary failure */ }
    throw error;
  }
}

async function switchConnectedClientToLocalLocked(
  options: { dryRun?: boolean } = {},
  deps: SwitchLocalDeps = {},
): Promise<SwitchLocalResult> {
  const now = deps.now ?? (() => new Date());
  const path = switchReceiptPath(deps);
  if (!options.dryRun) {
    const interrupted = readReceipt(path);
    if (interrupted?.phase === "prepared" || interrupted?.phase === "profile_merged") {
      return recoverInterruptedSwitch(interrupted, path, deps);
    }
    if (interrupted && interrupted.phase !== "rolled_back") throw new Error("switch_local_receipt_exists");
  }
  const connection = requireConnected(deps);
  const token = requireOwnedToken(connection, deps);
  // Required ordering: the disconnect transaction removes this token and client state.
  const profile = parsePortableProfile(await (deps.downloadProfile ?? downloadPortableProfile)(connection.serverUrl, token));
  (deps.assertConnectionUnchanged ?? assertClientConnectionUnchanged)(connection);
  const local = (deps.loadConfig ?? loadConfig)();
  if (!local.client || !sameClientConnectionOwner(local.client, connection)) throw new Error("switch_local_connection_changed");
  const codexConfig = (deps.readCodexConfig ?? defaultReadCodexConfig)();
  validateNativeMultiAgentCompatibility(profile, codexConfig);
  const plan = (deps.planMerge ?? planPortableProfileMerge)(local, profile);
  const activeAppServerPids = (deps.listActiveAppServers ?? listCodexAppServerProcesses)().map(process => process.pid);
  const ownedWsValue = (deps.readOwnedVoiceWsValue ?? (() => journaledInjectedRealtimeWsBaseUrl({ readOnly: true })))();
  const manualVoiceSettings = findManualVoiceSettings(codexConfig, ownedWsValue);
  const warnings = [...plan.warnings];
  if (activeAppServerPids.length > 0) warnings.push("Active Codex app-server processes were preserved; restart manually after active work is safe to interrupt.");
  if (manualVoiceSettings.length > 0) warnings.push("User-owned realtime port 10111 settings remain in native Codex config and were not removed.");
  const result: SwitchLocalResult = {
    dryRun: options.dryRun === true,
    changed: plan.diff.length > 0,
    sourceFingerprint: plan.sourceFingerprint,
    diff: plan.diff,
    warnings,
    activeAppServerPids,
    manualVoiceSettings,
    restartRequired: activeAppServerPids.length > 0,
    openCodexRestartRequired: options.dryRun !== true,
  };
  if (options.dryRun) return result;

  const previousReceipt = readReceipt(path);
  const created = now();
  let receipt: SwitchLocalReceipt = {
    schema: SWITCH_LOCAL_RECEIPT_SCHEMA,
    version: SWITCH_LOCAL_RECEIPT_VERSION,
    operationId: (deps.operationId ?? randomUUID)(),
    createdAt: created.toISOString(),
    updatedAt: created.toISOString(),
    phase: "prepared",
    sourceFingerprint: plan.sourceFingerprint,
    localBeforeFingerprint: portablePolicyFingerprint(local),
    localAfterFingerprint: portablePolicyFingerprint(plan.config),
    ownerFingerprint: ownerFingerprint(connection),
    apiKeyId: connection.apiKeyId,
    diff: plan.diff,
    warnings,
    activeAppServerPids,
    manualVoiceSettings,
  };
  writeReceipt(path, receipt, previousReceipt);
  let profileCommitted = false;
  try {
    commitProfile(local, connection, profile, plan, deps);
    profileCommitted = true;
    let next = receiptUpdate(receipt, "profile_merged", now());
    writeReceipt(path, next, receipt);
    receipt = next;
    const disconnected = await (deps.disconnect ?? disconnectClient)({ expectedOwner: connection });
    const manualAfterDisconnect = findManualVoiceSettings((deps.readCodexConfig ?? defaultReadCodexConfig)(), null);
    if (manualAfterDisconnect.length > 0 && manualVoiceSettings.length === 0) {
      warnings.push("User-owned realtime port 10111 settings remain in restored native Codex config and were not removed.");
    }
    result.manualVoiceSettings = manualAfterDisconnect;
    result.restartRequired ||= disconnected.restartRequired;
    next = receiptUpdate(receipt, "disconnected", now(), { manualVoiceSettings: manualAfterDisconnect, warnings });
    writeReceipt(path, next, receipt);
    receipt = next;
    const synced = await (deps.syncCodex ?? syncModelsToCodex)(undefined, (deps.loadConfig ?? loadConfig)(), null);
    const integration = { ok: synced.ok, status: synced.status, message: synced.message };
    if (!synced.ok) throw new Error(`switch_local_integration_regeneration_failed:${synced.status}:${synced.message}`);
    next = receiptUpdate(receipt, "complete", now(), { integration: receiptIntegration(integration) });
    writeReceipt(path, next, receipt);
    result.integration = integration;
    result.receiptPath = path;
    return result;
  } catch (error) {
    const failure = receiptSafeText(error instanceof Error ? error.message : String(error));
    try {
      if (profileCommitted && receipt.phase !== "disconnected") rollbackProfile(receipt, deps);
    } catch (rollbackError) {
      warnings.push(receiptSafeText(`Automatic portable-policy rollback failed: ${rollbackError instanceof Error ? rollbackError.message : String(rollbackError)}`, 2048));
    }
    const failed = receiptUpdate(receipt, "failed", now(), { failure, warnings });
    try { writeReceipt(path, failed, receipt); } catch { /* preserve the primary failure */ }
    throw error;
  }
}

export async function switchConnectedClientToLocal(
  options: { dryRun?: boolean } = {},
  deps: SwitchLocalDeps = {},
): Promise<SwitchLocalResult> {
  // A dry run must not create even a lock file. Confirmed operations use a separate lock from
  // connect/disconnect so the nested disconnect transaction can retain its established L/C order.
  if (options.dryRun) return switchConnectedClientToLocalLocked(options, deps);
  return withClientLifecycle(
    () => switchConnectedClientToLocalLocked(options, deps),
    { lockPath: switchOperationLockPath(deps) },
  );
}

async function rollbackSwitchLocalLocked(deps: SwitchLocalDeps = {}): Promise<{ receiptPath: string; changed: boolean; integration: SwitchLocalIntegrationResult }> {
  const path = switchReceiptPath(deps);
  const receipt = readReceipt(path);
  if (!receipt || (receipt.phase !== "complete" && receipt.phase !== "failed")) throw new Error("switch_local_rollback_unavailable");
  const changed = rollbackProfile(receipt, deps) === "committed";
  let next = receiptUpdate(receipt, "rolled_back", (deps.now ?? (() => new Date()))());
  writeReceipt(path, next, receipt);
  let integration: SwitchLocalIntegrationResult;
  try {
    const synced = await (deps.syncCodex ?? syncModelsToCodex)(undefined, (deps.loadConfig ?? loadConfig)(), null);
    integration = { ok: synced.ok, status: synced.status, message: synced.message };
  } catch (error) {
    integration = { ok: false, status: "failed", message: error instanceof Error ? error.message : String(error) };
  }
  const completed = receiptUpdate(next, "rolled_back", (deps.now ?? (() => new Date()))(), { integration: receiptIntegration(integration) });
  writeReceipt(path, completed, next);
  return { receiptPath: path, changed, integration };
}

export async function rollbackSwitchLocal(deps: SwitchLocalDeps = {}): Promise<{ receiptPath: string; changed: boolean; integration: SwitchLocalIntegrationResult }> {
  return withClientLifecycle(
    () => rollbackSwitchLocalLocked(deps),
    { lockPath: switchOperationLockPath(deps) },
  );
}
