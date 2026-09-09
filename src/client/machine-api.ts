import { journalOwner } from "../codex/journal";
import { diagnoseCodexShim, installCodexShim, uninstallCodexShim } from "../codex/shim";
import { readManagementJsonBody } from "../server/management/body";
import type { OcxClientConnectionConfig } from "../types";
import { disconnectClient, syncConnectedClient } from "./connect";
import { rollbackSwitchLocal, switchConnectedClientToLocal } from "./switch-local";

export type HubReachability = "unknown" | "online" | "offline" | "unauthorized";

export interface MachineStatusV1 {
  mode: "client";
  connected: true;
  machineBase: string;
  sharedBase: string;
  sharedServerOrigin: string;
  managementTransport: "direct" | "relay";
  apiKeyId: string;
  protocolVersion: 1;
  connectedAt: string;
  catalogSyncedAt?: string;
  hubReachability: HubReachability;
}

export interface MachineApiDeps {
  sync: typeof syncConnectedClient;
  disconnect: typeof disconnectClient;
  switchLocal: typeof switchConnectedClientToLocal;
  rollbackSwitchLocal: typeof rollbackSwitchLocal;
  scheduleStandaloneRecycle: () => void;
  hubReachability?: () => HubReachability;
  setHubReachability?: (value: HubReachability) => void;
}

const defaultDeps: MachineApiDeps = {
  sync: syncConnectedClient,
  disconnect: disconnectClient,
  switchLocal: switchConnectedClientToLocal,
  rollbackSwitchLocal,
  scheduleStandaloneRecycle: () => {},
};

function strictObject(value: unknown, allowed: readonly string[]): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const record = value as Record<string, unknown>;
  return Object.keys(record).every(key => allowed.includes(key)) ? record : null;
}

async function jsonBody(req: Request): Promise<unknown | Response> {
  try {
    return await readManagementJsonBody(req);
  } catch {
    return Response.json({ error: "invalid JSON body" }, { status: 400 });
  }
}

function statusPayload(req: Request, state: OcxClientConnectionConfig, deps: MachineApiDeps): MachineStatusV1 {
  const machineBase = new URL(req.url).origin;
  return {
    mode: "client",
    connected: true,
    machineBase,
    sharedBase: state.managementTransport === "relay"
      ? `${machineBase}/api/machine/hub-relay`
      : state.managementUrl,
    sharedServerOrigin: state.managementUrl,
    managementTransport: state.managementTransport,
    apiKeyId: state.apiKeyId,
    protocolVersion: state.protocolVersion,
    connectedAt: state.connectedAt,
    ...(state.catalogSyncedAt ? { catalogSyncedAt: state.catalogSyncedAt } : {}),
    hubReachability: deps.hubReachability?.() ?? "unknown",
  };
}

export async function handleMachineApi(
  req: Request,
  url: URL,
  state: OcxClientConnectionConfig,
  injected: MachineApiDeps = defaultDeps,
): Promise<Response | null> {
  const deps = { ...defaultDeps, ...injected };
  if (url.pathname === "/api/machine/status" && req.method === "GET") {
    return Response.json(statusPayload(req, state, deps), { headers: { "Cache-Control": "no-store" } });
  }
  if (url.pathname === "/api/machine/clients" && req.method === "GET") {
    return Response.json({
      selectedClients: [...state.selectedClients],
      journalOwner: journalOwner(),
      shim: diagnoseCodexShim(),
    }, { headers: { "Cache-Control": "no-store" } });
  }
  if (url.pathname === "/api/machine/sync" && req.method === "POST") {
    const body = await jsonBody(req);
    if (body instanceof Response) return body;
    const input = strictObject(body, ["restartCodex"]);
    if (!input || (input.restartCodex !== undefined && typeof input.restartCodex !== "boolean")) {
      return Response.json({ error: "invalid sync request" }, { status: 400 });
    }
    try {
      const result = await deps.sync(
        input.restartCodex === undefined ? {} : { restartCodex: input.restartCodex },
      );
      deps.setHubReachability?.("online");
      return Response.json({ success: true, ...result });
    } catch (error) {
      const message = error instanceof Error ? error.message : "client sync failed";
      deps.setHubReachability?.(/unauthor/i.test(message) ? "unauthorized" : "offline");
      return Response.json({ success: false, error: message }, { status: 502 });
    }
  }
  if (url.pathname === "/api/machine/shim" && req.method === "GET") {
    return Response.json(diagnoseCodexShim(), { headers: { "Cache-Control": "no-store" } });
  }
  if (url.pathname === "/api/machine/shim" && req.method === "POST") {
    const body = await jsonBody(req);
    if (body instanceof Response) return body;
    const input = strictObject(body, ["action"]);
    if (!input || (input.action !== "install" && input.action !== "repair" && input.action !== "uninstall")) {
      return Response.json({ error: "action must be install, repair, or uninstall" }, { status: 400 });
    }
    try {
      const result = input.action === "uninstall" ? uninstallCodexShim() : installCodexShim();
      return Response.json({ success: true, action: input.action, result, shim: diagnoseCodexShim() });
    } catch (error) {
      return Response.json({ success: false, error: error instanceof Error ? error.message : "shim action failed" }, { status: 409 });
    }
  }
  if (url.pathname === "/api/machine/disconnect" && req.method === "POST") {
    const body = await jsonBody(req);
    if (body instanceof Response) return body;
    const input = strictObject(body, ["keepCatalog"]);
    if (!input || (input.keepCatalog !== undefined && typeof input.keepCatalog !== "boolean")) {
      return Response.json({ error: "invalid disconnect request" }, { status: 400 });
    }
    try {
      const result = await deps.disconnect(input.keepCatalog === undefined ? {} : { keepCatalog: input.keepCatalog });
      deps.scheduleStandaloneRecycle();
      return Response.json({ success: true, ...result }, { status: 202 });
    } catch (error) {
      return Response.json({ success: false, error: error instanceof Error ? error.message : "disconnect failed" }, { status: 409 });
    }
  }
  if (url.pathname === "/api/machine/switch-local" && req.method === "POST") {
    const body = await jsonBody(req);
    if (body instanceof Response) return body;
    const input = strictObject(body, ["dryRun", "confirm", "rollback"]);
    if (!input
      || (input.dryRun !== undefined && typeof input.dryRun !== "boolean")
      || (input.confirm !== undefined && typeof input.confirm !== "boolean")
      || (input.rollback !== undefined && typeof input.rollback !== "boolean")
      || (input.dryRun === true && input.rollback === true)) {
      return Response.json({ error: "invalid switch-local request" }, { status: 400 });
    }
    const mutating = input.dryRun !== true;
    if (mutating && input.confirm !== true) {
      return Response.json({ error: "switch-local mutation requires confirm=true" }, { status: 400 });
    }
    try {
      const result = input.rollback === true
        ? await deps.rollbackSwitchLocal()
        : await deps.switchLocal({ dryRun: input.dryRun === true });
      // The request is running inside the connected listener. Recycling it would be an
      // implicit runtime restart, exactly what this workflow promises not to do while
      // active work may exist. The CLI/server supervisor can be restarted manually later.
      return Response.json({
        success: true,
        ...result,
        ...(mutating ? { openCodexRestartRequired: true } : {}),
      });
    } catch (error) {
      return Response.json({ success: false, error: error instanceof Error ? error.message : "switch local failed" }, { status: 409 });
    }
  }
  return null;
}
