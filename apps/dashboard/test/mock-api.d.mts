import type { Approvals, Channels, Gates, Ops, Overview, Reconciliation } from "@/lib/contract";
export const TOKEN: string;
export type State = { overview: Overview; gates: Gates; reconciliation: Reconciliation; approvals: Approvals; channels: Channels; ops: Ops };
export function createState(): State;
export function handle(state: State, method: string, path: string, body: unknown): { status: number; body: unknown };
