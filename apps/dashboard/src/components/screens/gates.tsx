"use client";
import { useEffect, useState } from "react";
import { ActionDialog, Field } from "@/components/action-dialog";
import { PageFrame } from "@/components/page-frame";
import { Button, Code, DataTable, Empty, Hash, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import { type Gates, reasonOk } from "@/lib/contract";
import { fmtNumber, fmtTime, humanize, NOT_REPORTED } from "@/lib/format";
import { LAYER_FILTERS, type LayerFilter, matchesFilter, parseLayerFilter } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

type Channel = Gates["channels"][number];

/** All ten deliverability slots are always listed, so a check the API leaves out is visible as a gap. */
export const CD_IDS = Array.from({ length: 10 }, (_, i) => `CD-${String(i + 1).padStart(2, "0")}`);

export function GatesScreen() {
  const resource = useResource(controlApi.gates);
  const [target, setTarget] = useState<Channel | null>(null);
  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [filter, setFilter] = useLayerFilter();

  return (
    <PageFrame title="Gates" intro="Every send passes four gates. One block is enough to stop it." resource={resource} notice={notice}>
      {(d) => (
        <>
          <LockPanel lock={d.safety_guard} />
          <Panel title="Policy gates" testId="gate-matrix" note="Declined layers are never built, so they always block social sends. Mail does not use them.">
            {d.gates.length === 0 ? <Empty>No gates reported. Treat every send as blocked.</Empty> : (
              <>
                <FilterBar gates={d.gates} filter={filter} onChange={setFilter} />
                <div className="grid gap-x-14 gap-y-2 md:grid-cols-2">{d.gates.map((g) => <GateBlock key={`${g.gate}/${filter}`} gate={g} filter={filter} />)}</div>
              </>
            )}
          </Panel>
          <Panel title="Rate limits" testId="rate-limits" note="The fixed ceilings that the gates enforce.">
            <DataTable caption="Rate limits" testId="rate-limit-table" rows={Object.entries(d.rate_limits)} rowKey={([k]) => k} empty="No rate limits reported."
              columns={[
                { label: "Limit", cell: ([k]) => humanize(k) },
                { label: "Ceiling", cell: ([, v]) => fmtNumber(v) },
              ]} />
          </Panel>
          <DeliverabilityPanel checks={d.deliverability} />
          <Panel title="Rollout waves" testId="rollout" note="How many accounts each branch may use: 2, then 5, 15 and 50.">
            <DataTable caption="Rollout waves" rows={d.rollout} rowKey={(r) => `${r.branch}/${r.platform}`} empty="No rollout wave set. Every branch is blocked."
              columns={[
                { label: "Branch", cell: (r) => r.branch },
                { label: "Platform", cell: (r) => r.platform },
                { label: "Wave", cell: (r) => fmtNumber(r.wave) },
              ]} />
          </Panel>
          <Panel title="Channels" testId="channel-controls" note="Pausing holds one channel. Resuming still leaves all four gates in place.">
            <DataTable caption="Channel pause controls" rows={d.channels} rowKey={(c) => c.channel} rowTestId={(c) => `channel-${c.channel}`} empty="No channels reported."
              columns={[
                { label: "Channel", cell: (c) => humanize(c.channel) },
                { label: "State", cell: (c) => <Status tone={c.paused ? "warn" : "good"} testId={`channel-state-${c.channel}`}>{c.paused ? "Paused" : "Running"}</Status> },
                { label: "Reason", cell: (c) => c.reason ?? "None given" },
                { label: "Since", cell: (c) => fmtTime(c.since) },
                {
                  label: "Action",
                  cell: (c) => (
                    <Button testId={`channel-toggle-${c.channel}`} aria-label={`${c.paused ? "Resume" : "Pause"} ${c.channel}`}
                      onClick={() => { setReason(""); setNotice(null); setTarget(c); }}>
                      {c.paused ? "Resume" : "Pause"}
                    </Button>
                  ),
                },
              ]} />
          </Panel>
          {target ? (
            <ActionDialog testId="channel-modal" title={`${target.paused ? "Resume" : "Pause"} ${target.channel}?`}
              confirmLabel={target.paused ? "Resume channel" : "Pause channel"} danger={!target.paused}
              ready={reasonOk(reason)} onClose={() => setTarget(null)}
              onConfirm={async () => {
                const want = !target.paused;
                const res = await controlApi.setChannelPause(target.channel, { action: want ? "PAUSE" : "RESUME", reason: reason.trim() });
                if (res.paused !== want) throw new Error("The Control API did not apply the change.");
                setNotice(`${humanize(target.channel)} is ${want ? "paused" : "running"}.`);
                await resource.reload();
              }}>
              <p>{target.paused ? "Jobs on this channel can be authorized again." : "New jobs on this channel hold until you resume it."}</p>
              <Field label="Reason" hint="At least 3 characters. Saved with the change." value={reason} onChange={setReason} testId="channel-reason" />
            </ActionDialog>
          ) : null}
        </>
      )}
    </PageFrame>
  );
}

function LockPanel({ lock }: { lock: Gates["safety_guard"] }) {
  const ok = lock.status === "MATCH";
  return (
    <Panel title="Safety lock" testId="safety-lock"
      note="SHA-256 of the locked safety files. Any difference from the reviewed lock blocks every gate."
      action={<Status tone={ok ? "good" : "bad"} testId="safety-lock-badge">{ok ? "SHA-256 match" : humanize(lock.status)}</Status>}>
      <DataTable caption="Locked files" rows={Object.entries(lock.sha256)} rowKey={([path]) => path} empty="The locked files could not be read."
        columns={[
          { label: "File", cell: ([path]) => <Code>{path}</Code> },
          { label: "Current SHA-256", cell: ([, hash]) => <Hash value={hash} /> },
        ]} />
    </Panel>
  );
}

/** The filter lives in the address (/gates?layers=declined), so a filtered view can be reloaded and shared. */
function useLayerFilter(): [LayerFilter, (f: LayerFilter) => void] {
  const [filter, setFilter] = useState<LayerFilter>("all");
  useEffect(() => setFilter(parseLayerFilter(window.location.search)), []);
  return [filter, (f) => {
    setFilter(f);
    window.history.replaceState(window.history.state, "", f === "all" ? window.location.pathname : `?layers=${f}`);
  }];
}

function FilterBar({ gates, filter, onChange }: { gates: Gates["gates"]; filter: LayerFilter; onChange: (f: LayerFilter) => void }) {
  const layers = gates.flatMap((g) => g.layers);
  const shown = layers.filter((l) => matchesFilter(l, filter)).length;
  return (
    <div role="group" aria-label="Show layers" className="mb-5 flex flex-wrap items-center gap-2" data-testid="gate-filter">
      {LAYER_FILTERS.map((f) => (
        <Button key={f} testId={`gate-filter-${f}`} aria-pressed={f === filter} variant={f === filter ? "primary" : "quiet"} onClick={() => onChange(f)}>{humanize(f)}</Button>
      ))}
      <span role="status" className="ml-1 text-[14px] tabular-nums text-muted" data-testid="gate-filter-count">{shown} of {layers.length} layers</span>
    </div>
  );
}

function GateBlock({ gate, filter }: { gate: Gates["gates"][number]; filter: LayerFilter }) {
  const layers = gate.layers.filter((l) => matchesFilter(l, filter));
  const active = gate.layers.filter((l) => l.status === "PROTECTIVE").length;
  return (
    <div className="border-t border-line pt-4" data-testid={`gate-${gate.gate}`}>
      <div className="flex items-baseline justify-between gap-4 tabular-nums">
        <h3 className="font-semibold">Gate {gate.gate}: {gate.name}</h3>
        <span className="shrink-0 text-[14px] text-muted" data-testid={`gate-${gate.gate}-status`}>{active} enforced, {gate.layers.length - active} declined</span>
      </div>
      <details className="mt-1 pb-3" open={filter !== "all"}>
        <summary className="min-h-11 py-2.5 text-[14px] text-action">Show layers</summary>
        <ul className="divide-y divide-line text-[14px]">
          {layers.length === 0 ? <li className="py-2 text-muted">No {filter} layers in this gate</li> : null}
          {layers.map((l) => (
            <li key={l.layer_id} data-testid={`layer-${l.layer_id}`} className="flex justify-between gap-4 py-2">
              <span className="min-w-0"><span className="mr-2 tabular-nums text-muted">{l.layer_id}</span>{l.name}</span>
              <span className="shrink-0">{l.status === "PROTECTIVE" ? <Status tone="good">Enforced</Status> : <Status tone="neutral">Declined</Status>}</span>
            </li>
          ))}
        </ul>
      </details>
    </div>
  );
}

function DeliverabilityPanel({ checks }: { checks: Gates["deliverability"] }) {
  const byId = new Map(checks.map((c) => [c.check_id, c]));
  const ids = [...CD_IDS, ...checks.map((c) => c.check_id).filter((id) => !CD_IDS.includes(id))];
  const rows = ids.map((id) => ({ id, check: byId.get(id) ?? null }));
  return (
    <Panel title="Deliverability checks" testId="deliverability">
      <DataTable caption="Deliverability checks CD-01 to CD-10" rows={rows} rowKey={(r) => r.id} rowTestId={(r) => `check-${r.id}`} empty=""
        columns={[
          { label: "Check", cell: (r) => r.id },
          { label: "Name", cell: (r) => r.check?.name ?? NOT_REPORTED },
          {
            label: "Result",
            cell: ({ check }) => check === null || check.status === "UNKNOWN" ? <Status tone="warn">Unknown</Status>
              : <Status tone={check.status === "PASS" ? "good" : "bad"}>{humanize(check.status)}</Status>,
          },
          { label: "Checked", cell: (r) => fmtTime(r.check?.checked_at ?? null) },
        ]} />
    </Panel>
  );
}
