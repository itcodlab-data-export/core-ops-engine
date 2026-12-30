"use client";
import { useState } from "react";
import { ActionDialog, Field, Select } from "@/components/action-dialog";
import { PageFrame } from "@/components/page-frame";
import { Button, Code, DataTable, Empty, Facts, Meter, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import type { Channels, OnboardingResult } from "@/lib/contract";
import { fmtNumber, fmtTime, humanize, NOT_REPORTED } from "@/lib/format";
import type { Tone } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

const WARMUP_DAYS = 14;
/** The three files every channel plug-in must have (channels/<name>/). The API does not report their state yet. */
const PLUGIN_FILES = [
  { file: "policy.yaml", about: "What the channel may do, and its limits" },
  { file: "connector.yaml", about: "The provider's official API and scopes" },
  { file: "onboarding.yaml", about: "How the owner connects an account" },
];
const ACCOUNT_REF = /^[A-Za-z0-9][A-Za-z0-9:_.-]{0,127}$/;
const CHANNEL_TONE: Record<Channels["channels"][number]["status"], Tone> = { ACTIVE: "good", INACTIVE: "neutral", COOLDOWN: "warn", SUSPENDED: "bad", RETIRED: "neutral" };
const ADAPTER_TONE: Record<Channels["adapters"][number]["status"], Tone> = { HEALTHY: "good", DEGRADED: "warn", DOWN: "bad", UNKNOWN: "warn" };

export function ChannelsScreen() {
  const resource = useResource(controlApi.channels);
  const [open, setOpen] = useState(false);
  const [channel, setChannel] = useState("");
  const [account, setAccount] = useState("");
  const [owned, setOwned] = useState(false);
  const [started, setStarted] = useState<OnboardingResult | null>(null);

  return (
    <PageFrame title="Channels" intro="Accounts connected through each provider's official API, and the adapters around them." resource={resource}>
      {(d) => (
        <>
          {started ? (
            <Panel title="Onboarding started" testId="onboarding-result">
              <p className="text-[14px]">
                {started.status === "PENDING_OWNER_AUTH" ? "The account owner now has to approve access with the provider." : "The connection is in progress."}{" "}
                {humanize(started.channel)} account <Code>{started.account_ref}</Code>, reference <Code>{started.onboarding_id}</Code>
              </p>
            </Panel>
          ) : null}
          <Panel title="Connected accounts" testId="channel-list"
            action={<Button variant="primary" testId="onboarding-open" onClick={() => { setChannel(""); setAccount(""); setOwned(false); setOpen(true); }}>Connect an account</Button>}>
            {d.channels.length === 0 ? <Empty testId="channels-empty">No accounts connected.</Empty> : (
              <ul className="divide-y divide-line">{d.channels.map((c) => <AccountRow key={`${c.channel}/${c.account_ref}`} c={c} />)}</ul>
            )}
          </Panel>
          <div className="grid gap-5 md:grid-cols-2">
            <Panel title="Warm-up ramp" testId="warmup-tiers" note="A new account starts slow for 14 days.">
              <DataTable caption="Warm-up tiers" rows={d.warmup_tiers} rowKey={(t) => t.below_age_days} empty="No warm-up tiers reported."
                columns={[
                  { label: "Account age", cell: (t) => `Under ${fmtNumber(t.below_age_days)} days` },
                  { label: "Most sends per day", cell: (t) => fmtNumber(t.max_sends_per_day) },
                ]} />
            </Panel>
            <Panel title="Strike ladder" testId="cooldown-tiers" note="What happens when a provider challenges an account.">
              <DataTable caption="Strike ladder" rows={d.cooldown_tiers} rowKey={(t) => t.strike} empty="No strike ladder reported."
                columns={[
                  { label: "Strike", cell: (t) => fmtNumber(t.strike) },
                  { label: "Result", cell: (t) => t.cooldown_hours === null ? <Status tone="bad">Account retired</Status> : `${fmtNumber(t.cooldown_hours)} hour cooldown` },
                ]} />
            </Panel>
          </div>
          <Panel title="Plug-in files" testId="plugin-files" note="Every channel needs these three files. The Control API does not report whether they are valid yet.">
            <Facts rows={PLUGIN_FILES.map((f) => ({ label: f.file, value: f.about }))} />
          </Panel>
          <section aria-label="Adapters" data-testid="adapter-list">
            <h2 className="mb-4 mt-9 text-[22px] font-semibold tracking-tight">Adapters</h2>
            {d.adapters.length === 0 ? <Empty testId="adapters-empty">No adapters reported.</Empty> : (
              <div className="grid gap-5 md:grid-cols-2 lg:grid-cols-3">
                {d.adapters.map((a) => (
                  <Panel key={a.adapter} title={a.adapter} testId={`adapter-${a.adapter}`} action={<Status tone={ADAPTER_TONE[a.status]}>{humanize(a.status)}</Status>}>
                    <Facts rows={[{ label: "Checked", value: fmtTime(a.checked_at) }]} />
                  </Panel>
                ))}
              </div>
            )}
          </section>
          {open ? (
            <ActionDialog testId="onboarding-modal" title="Connect an account" confirmLabel="Start connecting" onClose={() => setOpen(false)}
              ready={owned && channel !== "" && ACCOUNT_REF.test(account)}
              onConfirm={async () => {
                setStarted(await controlApi.startOnboarding({ channel, account_ref: account, owner_authorized: true }));
                await resource.reload();
              }}>
              <p>The owner approves access on the provider&apos;s official page. No password is entered here.</p>
              <ChannelPicker value={channel} onChange={setChannel} />
              <Field label="Account reference" hint="A short internal name, like sales_mail_01. Not an email address or phone number." value={account} onChange={setAccount} testId="onboarding-account" />
              <label className="flex min-h-11 items-start gap-3 text-[14px]">
                <input type="checkbox" className="mt-0.5 size-5 shrink-0 accent-action" checked={owned} onChange={(e) => setOwned(e.target.checked)} data-testid="onboarding-owned" />
                This account belongs to us, or its owner has authorized us to connect it.
              </label>
            </ActionDialog>
          ) : null}
        </>
      )}
    </PageFrame>
  );
}

/** Channel names come from the gate state, which lists channels that have no account yet. */
function ChannelPicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const known = useResource(controlApi.gates);
  if (known.data) return <Select label="Channel" value={value} onChange={onChange} options={known.data.channels.map((c) => c.channel)} testId="onboarding-channel" />;
  return <p className="text-[14px] text-muted" role="status">{known.error ? `The channel list could not be loaded. ${known.error.message}` : "Loading the channel list"}</p>;
}

function AccountRow({ c }: { c: Channels["channels"][number] }) {
  const day = c.warmup_day;
  return (
    <li className="grid gap-x-14 gap-y-4 py-6 first:pt-0 last:pb-0 md:grid-cols-2" data-testid={`channel-card-${c.account_ref}`}>
      <div className="min-w-0">
        <h3 className="text-[17px] font-semibold">{humanize(c.channel)}</h3>
        <p className="text-[14px] text-muted"><Status tone={CHANNEL_TONE[c.status]}>{humanize(c.status)}</Status>. Account <Code>{c.account_ref}</Code></p>
        <div className="mt-2">
          <Facts rows={[
            { label: "Sends per day now", value: fmtNumber(c.warmup_daily_cap) },
            { label: "Cooldown until", value: c.cooldown_until === null ? "None" : fmtTime(c.cooldown_until) },
          ]} />
        </div>
      </div>
      <div className="min-w-0">
        <p className="mb-3 flex justify-between gap-4 text-[14px] tabular-nums">
          <span className="font-medium">Warm-up</span>
          <span data-testid={`warmup-${c.account_ref}`}>{day === null ? NOT_REPORTED : day >= WARMUP_DAYS ? "Complete" : `Day ${fmtNumber(day)} of ${WARMUP_DAYS}`}</span>
        </p>
        <Meter label={`Warm-up of ${c.account_ref}`} percent={day === null ? null : Math.min(100, (day / WARMUP_DAYS) * 100)} tone="good" />
      </div>
    </li>
  );
}
