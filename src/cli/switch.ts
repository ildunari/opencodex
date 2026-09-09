import { rollbackSwitchLocal, switchConnectedClientToLocal, type SwitchLocalDeps } from "../client/switch-local";
import { CliUsageError, printData, rejectArgs, runCliAction, takeFlag } from "./runtime-api";

export const SWITCH_USAGE = `Usage:
  ocx switch local --dry-run [--json]
  ocx switch local --yes [--json]
  ocx switch local --rollback --yes [--json]`;

export interface SwitchCommandDeps extends SwitchLocalDeps {}

function displayValue(present: boolean, value: unknown): string {
  return present ? JSON.stringify(value) : "<unset>";
}

function resultLines(result: Awaited<ReturnType<typeof switchConnectedClientToLocal>>): string[] {
  if (result.dryRun) {
    return [
      `Dry run: ${result.diff.length} portable policy change${result.diff.length === 1 ? "" : "s"}; no files or processes changed.`,
      ...result.diff.map(entry => `  ${entry.path}: ${displayValue(entry.beforePresent, entry.before)} -> ${displayValue(entry.afterPresent, entry.after)}`),
      ...result.warnings.map(warning => `Warning: ${warning}`),
    ];
  }
  return [
    "Switched this machine to local OpenCodex and regenerated the Codex integration.",
    `Portable policy changes: ${result.diff.length}. Receipt: ${result.receiptPath}`,
    ...result.warnings.map(warning => `Warning: ${warning}`),
    ...(result.restartRequired ? ["Active application processes were not restarted; restart them manually when safe."] : []),
    ...(result.openCodexRestartRequired ? ["A running OpenCodex process was not restarted; restart it manually when safe to load standalone mode."] : []),
  ];
}

export async function handleSwitchCommand(argv: string[], deps: SwitchCommandDeps = {}): Promise<number> {
  return runCliAction(async () => {
    const args = [...argv];
    if (args.shift() !== "local") throw new CliUsageError("switch target must be local", SWITCH_USAGE);
    const wantsJson = takeFlag(args, "--json");
    const dryRun = takeFlag(args, "--dry-run");
    const confirmed = takeFlag(args, "--yes");
    const rollback = takeFlag(args, "--rollback");
    rejectArgs(args, SWITCH_USAGE, { redactValues: true });
    if (dryRun && rollback) throw new CliUsageError("--dry-run and --rollback cannot be combined", SWITCH_USAGE);
    if (dryRun && confirmed) throw new CliUsageError("--yes is not used with --dry-run", SWITCH_USAGE);
    if (!dryRun && !confirmed) throw new CliUsageError("switch local mutations require --yes; inspect first with --dry-run", SWITCH_USAGE);
    if (rollback) {
      const result = await rollbackSwitchLocal(deps);
      printData(result, wantsJson, [
        `Portable policy rollback ${result.changed ? "applied" : "was already current"}.`,
        `Receipt: ${result.receiptPath}`,
        "This rollback does not recreate the former hub connection or admission token.",
      ]);
      return;
    }
    const result = await switchConnectedClientToLocal({ dryRun }, deps);
    printData(result, wantsJson, resultLines(result));
  });
}
