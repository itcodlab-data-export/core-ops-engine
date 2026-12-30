"use client";
import { useState } from "react";
import { ActionDialog, Field } from "@/components/action-dialog";
import { PageFrame } from "@/components/page-frame";
import { Button, Facts, Meter, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import { type Overview, reasonOk } from "@/lib/contract";
import { fmtDuration, fmtNumber, fmtTime, humanize, NOT_REPORTED } from "@/lib/format";
import { cuMarks, cuUsage, eacStatus } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

export function OverviewScreen() {
  const resource = useResource(controlApi.overview);
  const [asking, setAsking] = useState<boolean | null>(null); // the engaged value being asked for
  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState<string | null>(null);

  const ask = (engaged: boolean) => { setReason(""); setNotice(null); setAsking(engaged); };

  return (
    <>
    <PageFrame title="Overview" intro="Can anything send right now, and is the system healthy enough to let it?" resource={resource} notice={notice}
      whenDown={<EmergencyStop onAsk={() => ask(true)} />}>
      {(d) => (
        <>
          <KillSwitchPanel data={d.kill_switch} onAsk={ask} />
          <div className="grid gap-5 md:grid-cols-2">
            <CuPanel neon={d.neon} />
            <EacPanel eac={d.eac} />
          </div>
          <GatewayPanel gateway={d.gateway} channels={d.channels} />
        </>
      )}
    </PageFrame>
      {asking !== null ? (
        <ActionDialog
          testId="kill-switch-modal"
          title={asking ? "Stop all sending?" : "Allow sending again?"}
          confirmLabel={asking ? "Stop all sending" : "Allow sending"}
          danger={asking}
          phrase={asking ? undefined : "RESUME"}
          ready={reasonOk(reason)}
          onClose={() => setAsking(null)}
          onConfirm={async () => {
            const res = await controlApi.setKillSwitch({ engaged: asking, reason: reason.trim() });
            if (res.engaged !== asking) throw new Error("The Control API did not apply the change. The switch is still in its old position.");
            setNotice(`${asking ? "Kill switch is on." : "Kill switch is off."} ${res.sync === "PUSHED" ? "EAC has the change." : "Saved, but EAC does not have it yet. It will be pushed on the next sync."}`);
            await resource.reload();
          }}
        >
          <p>
            {asking
              ? "Every channel stops at the next check before a send. Queued jobs stay queued and opt-outs keep working."
              : "Jobs can send again on every channel that is not paused. Each one still has to pass all four gates."}
          </p>
          <Field label="Reason" hint="At least 3 characters. Saved with the change." value={reason} onChange={setReason} testId="kill-switch-reason" />
        </ActionDialog>
      ) : null}
    </>
  );
}

/** The stop button must not depend on the status read working. */
function EmergencyStop({ onAsk }: { onAsk: () => void }) {
  return (
    <Panel title="Global kill switch" testId="kill-switch-fallback" note="The current state is unknown. You can still ask the API to stop all sending.">
      <Button variant="danger" testId="kill-switch-engage" onClick={onAsk}>Stop all sending</Button>
    </Panel>
  );
}

function KillSwitchPanel({ data, onAsk }: { data: Overview["kill_switch"]; onAsk: (engaged: boolean) => void }) {
  return (
    <section aria-label="Global kill switch" data-testid="kill-switch-card" data-state={data.state}
      className={`rounded-[18px] border bg-white p-6 shadow-[0_1px_3px_rgb(0_0_0/0.04)] md:p-9 ${data.engaged ? "border-alert" : "border-line"}`}>
      <div className="flex flex-wrap items-center justify-between gap-6">
        <div className="min-w-0">
          <h2 className="font-medium text-muted">Global kill switch</h2>
          <p className={`mt-1 text-[28px] font-semibold leading-tight tracking-tight md:text-[34px] ${data.engaged ? "text-alert" : ""}`} data-testid="kill-switch-state">
            {data.state === "ON" ? "On. All sending is stopped." : data.engaged ? "State unknown, treated as on." : "Off. Sending is allowed."}
          </p>
          <p className="mt-2 text-[14px] tabular-nums text-muted [overflow-wrap:anywhere]">
            Last changed: {fmtTime(data.changed_at)}
          </p>
        </div>
        <div className="flex flex-wrap gap-3">
          {data.state !== "ON" ? <Button variant="danger" testId="kill-switch-engage" onClick={() => onAsk(true)}>Stop all sending</Button> : null}
          {data.engaged ? <Button testId="kill-switch-release" onClick={() => onAsk(false)}>Allow sending</Button> : null}
        </div>
      </div>
    </section>
  );
}

function CuPanel({ neon }: { neon: Overview["neon"] }) {
  const u = cuUsage(neon);
  return (
    <Panel title="Neon compute this month" testId="neon-cu-card">
      <p className="text-[40px] font-semibold leading-none tracking-tight tabular-nums" data-testid="neon-cu-percent">
        {neon.cu_percent === null ? <span className="text-[24px]">{NOT_REPORTED}</span> : `${neon.cu_percent.toFixed(1)}%`}
      </p>
      <p className="mb-5 mt-2 text-[14px] tabular-nums text-muted">
        <Status tone={u.tone} testId="neon-cu-level">{humanize(neon.tier)}</Status>. {u.note}
      </p>
      <Meter label="Neon compute used" percent={neon.cu_percent} tone={u.tone} marks={cuMarks(neon.tier_thresholds_percent)} testId="neon-cu-gauge" />
      <div className="mt-3">
        <Facts rows={[
          { label: "Used", value: neon.used_cu_hours === null ? NOT_REPORTED : `${fmtNumber(neon.used_cu_hours)} CU hours` },
          { label: "Free budget", value: `${fmtNumber(neon.budget_cu_hours)} CU hours` },
        ]} />
      </div>
    </Panel>
  );
}

function EacPanel({ eac }: { eac: Overview["eac"] }) {
  const s = eacStatus(eac);
  const quota = eac.daily_quota_percent;
  return (
    <Panel title="EAC sync" testId="eac-card">
      <p className="text-[40px] font-semibold leading-none tracking-tight tabular-nums" data-testid="eac-lag">
        {eac.watermark_lag_ms === null ? <span className="text-[24px]">{NOT_REPORTED}</span> : fmtDuration(eac.watermark_lag_ms)}
      </p>
      <p className="mb-5 mt-2 text-[14px] tabular-nums text-muted">
        <Status tone={s.tone} testId="eac-status">{s.label}</Status>. Watermark lag behind Neon
      </p>
      <Meter label="EAC free daily requests used" percent={quota} tone={quota === null ? "neutral" : quota >= 95 ? "bad" : quota >= 75 ? "warn" : "good"} testId="eac-quota" />
      <div className="mt-3">
        <Facts rows={[
          { label: "Free daily requests used", value: quota === null ? NOT_REPORTED : `${fmtNumber(quota)}%`, testId: "eac-requests" },
          { label: "Lag limit", value: fmtDuration(eac.max_lag_ms) },
        ]} />
      </div>
    </Panel>
  );
}

function GatewayPanel({ gateway, channels }: { gateway: Overview["gateway"]; channels: Overview["channels"] }) {
  return (
    <Panel title="Gateway watchdog" testId="watchdog-card"
      action={<Status tone={gateway.state === "HEALTHY" ? "good" : "bad"} testId="watchdog-state">{humanize(gateway.state)}</Status>}>
      <div className="grid gap-x-14 md:grid-cols-2">
        <Facts rows={[
          { label: "Last heartbeat", value: fmtTime(gateway.last_heartbeat_at) },
          { label: "Reason", value: gateway.reason ? humanize(gateway.reason) : "None" },
        ]} />
        <div className="border-t border-line md:border-t-0">
          <Facts rows={[
            { label: "Active channels", value: `${fmtNumber(channels.active)} of ${fmtNumber(channels.total)}`, testId: "channels-active" },
            { label: "Paused channels", value: fmtNumber(channels.paused), testId: "channels-paused" },
          ]} />
        </div>
      </div>
    </Panel>
  );
}
