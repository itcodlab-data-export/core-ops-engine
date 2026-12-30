"use client";
import { PageFrame } from "@/components/page-frame";
import { Code, DataTable, Empty, Facts, Hash, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import { BACKUP_SYSTEMS } from "@/lib/contract";
import { fmtNumber, fmtTime, humanize, NOT_REPORTED } from "@/lib/format";
import type { Tone } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

/** Unknown words stay neutral: only a clear success is shown as good. */
export function statusTone(status: string): Tone {
  const s = status.toUpperCase();
  if (["OK", "PASS", "PASSED", "SUCCESS", "MERGED", "DONE"].includes(s)) return "good";
  if (["FAIL", "FAILED", "FAILURE", "ERROR"].includes(s)) return "bad";
  return s === "UNKNOWN" ? "warn" : "neutral";
}

/** The KV state belongs to /overview, so both are read. Losing the KV line must not hide the backups. */
const load = async (signal: AbortSignal) => {
  const [ops, kv] = await Promise.all([controlApi.ops(signal), controlApi.overview(signal).then((o) => o.kv_cache, () => null)]);
  return { ...ops, kv };
};

export function OpsScreen() {
  const resource = useResource(load);
  return (
    <PageFrame title="Operations" intro="Backups, restore drills, opt-outs and the build history." resource={resource}>
      {(d) => {
        const drills = d.backups.flatMap((b) => b.restore_drills.map((r) => ({ ...r, system: b.system })))
          .sort((a, b) => Date.parse(b.performed_at) - Date.parse(a.performed_at));
        return (
          <>
            <div className="grid gap-5 md:grid-cols-3" data-testid="backup-grid">
              {BACKUP_SYSTEMS.map((system) => {
                const b = d.backups.find((x) => x.system === system);
                const last = drills.find((x) => x.system === system);
                return (
                  <Panel key={system} title={`${system} backup`} testId={`backup-${system}`}
                    action={<Status tone={b ? statusTone(b.status) : "bad"}>{b ? humanize(b.status) : NOT_REPORTED}</Status>}>
                    <Facts rows={[
                      { label: "Last backup", value: fmtTime(b?.last_backup_at ?? null) },
                      { label: "Last drill", value: last ? fmtTime(last.performed_at) : "Never run" },
                      { label: "Drill result", value: last ? <Status tone={statusTone(last.status)}>{humanize(last.status)}</Status> : "None" },
                    ]} />
                  </Panel>
                );
              })}
            </div>
            <Panel title="Restore drills" testId="restore-drills">
              <DataTable caption="Restore drill history" rows={drills} rowKey={(r) => `${r.system}/${r.performed_at}`} empty="No restore drill has run yet. Backups are unproven until one passes."
                columns={[
                  { label: "Backup", cell: (r) => r.system },
                  { label: "Result", cell: (r) => <Status tone={statusTone(r.status)}>{humanize(r.status)}</Status> },
                  { label: "Run at", cell: (r) => fmtTime(r.performed_at) },
                ]} />
            </Panel>
            <Panel title="Global suppression" testId="suppression" note="People who opted out, on every channel. Contacts are stored as hashes only.">
              <div className="flex flex-wrap gap-x-14 gap-y-3 tabular-nums">
                <p><span className="block text-[32px] font-semibold leading-tight tracking-tight" data-testid="suppression-total">{fmtNumber(d.suppression.total)}</span><span className="text-[14px] text-muted">contacts suppressed</span></p>
                <p><span className="block text-[32px] font-semibold leading-tight tracking-tight" data-testid="suppression-version">{fmtNumber(d.suppression.version)}</span><span className="text-[14px] text-muted">current version</span></p>
              </div>
            </Panel>
            <Panel title="A10 inbound log" testId="inbound-log" note="Website enquiries, which cancel cold outreach to the same person.">
              <DataTable caption="A10 inbound events" rows={d.a10_inbound} rowKey={(e) => e.event_id} empty="No inbound events yet."
                columns={[
                  { label: "Event", cell: (e) => <Code>{e.event_id}</Code> },
                  { label: "Outcome", cell: (e) => humanize(e.outcome) },
                  { label: "Received", cell: (e) => fmtTime(e.received_at) },
                ]} />
            </Panel>
            <Panel title="Build ledger" testId="dev-ledger" note="DEV M record of pull requests, checks and merges."
              action={<Status tone={d.kv === null ? "warn" : "good"} testId="kv-badge">{d.kv === null ? "KV not reported" : `KV read-only, ${humanize(d.kv.status).toLowerCase()}`}</Status>}>
              {d.dev_ledger.length === 0 ? <Empty testId="dev-ledger-empty">No build events yet.</Empty> : (
                <ol className="divide-y divide-line">
                  {d.dev_ledger.map((e) => (
                    <li key={e.event_id} className="grid gap-x-6 gap-y-0.5 py-3 text-[14px] tabular-nums md:grid-cols-[190px_1fr_auto]" data-testid={`dev-event-${e.event_id}`}>
                      <time dateTime={e.recorded_at} className="text-muted">{fmtTime(e.recorded_at)}</time>
                      <span className="min-w-0 [overflow-wrap:anywhere]">{e.kind === "PR" || e.kind === "CI" ? e.kind : humanize(e.kind)} {e.ref}{e.commit_sha ? <> <Hash value={e.commit_sha} /></> : null}</span>
                      <Status tone={statusTone(e.status)}>{humanize(e.status)}</Status>
                    </li>
                  ))}
                </ol>
              )}
            </Panel>
          </>
        );
      }}
    </PageFrame>
  );
}
