"use client";
import { useState } from "react";
import { ActionDialog, Field } from "@/components/action-dialog";
import { PageFrame } from "@/components/page-frame";
import { Button, Code, DataTable, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import { type QueueItem, reasonOk } from "@/lib/contract";
import { fmtNumber, fmtTime, humanize } from "@/lib/format";
import { settleOptions } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

const CHECK_TEXT = { SENT: "Sent", NOT_SENT: "Not sent", UNKNOWN: "No answer yet" } as const;
type Pending = { item: QueueItem; action: "CONFIRM" | "SAFE_ABORT" };

export function ReconciliationScreen() {
  const resource = useResource(controlApi.reconciliation);
  const [pending, setPending] = useState<Pending | null>(null);
  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState<string | null>(null);

  const ask = (p: Pending) => { setReason(""); setNotice(null); setPending(p); };
  const confirming = pending?.action === "CONFIRM";

  return (
    <PageFrame title="Reconciliation" intro="Sends with an unknown result wait here. Nothing is retried until you settle it." resource={resource} notice={notice}>
      {(d) => (
        <>
          <Panel title="Waiting for a decision" testId="reconciliation-queue" note="You can only settle a job the way the provider's own sent check answered.">
            <DataTable caption="Jobs that need reconciliation" rows={d.queue} rowKey={(i) => i.job_id} rowTestId={(i) => `job-${i.job_id}`}
              testId="reconciliation-table" empty="Nothing to reconcile. Every send has a known result."
              columns={[
                { label: "Job", cell: (i) => <Code>{i.job_id}</Code> },
                { label: "Branch", cell: (i) => `${i.branch}, ${i.channel}` },
                { label: "State", cell: (i) => <Status tone="bad">{humanize(i.state)}</Status> },
                { label: "Provider check", cell: (i) => <span data-testid={`check-${i.job_id}`}>{CHECK_TEXT[i.provider_check]}</span> },
                { label: "Since", cell: (i) => fmtTime(i.since) },
                {
                  label: "Action",
                  cell: (i) => {
                    const can = settleOptions(i);
                    return (
                      <span className="flex flex-wrap justify-end gap-2 md:justify-start">
                        <Button testId={`confirm-${i.job_id}`} aria-label={`Confirm ${i.job_id}`} disabled={!can.confirm} onClick={() => ask({ item: i, action: "CONFIRM" })}>Confirm</Button>
                        <Button testId={`abort-${i.job_id}`} aria-label={`Safe abort ${i.job_id}`} disabled={!can.abort} onClick={() => ask({ item: i, action: "SAFE_ABORT" })}>Safe abort</Button>
                      </span>
                    );
                  },
                },
              ]} />
          </Panel>
          <Panel title="Policy decisions" testId="policy-decisions" note="UPE and IDG verdicts. This log can only be added to.">
            <DataTable caption="Policy decisions" testId="policy-table" rows={d.policy_decisions} rowKey={(p) => p.decision_id} empty="No policy decisions yet."
              columns={[
                { label: "Decision", cell: (p) => <Status tone={p.decision === "ALLOW" ? "good" : p.decision === "HOLD" ? "warn" : "bad"}>{humanize(p.decision)}</Status> },
                { label: "Job", cell: (p) => <Code>{p.job_id}</Code> },
                { label: "Rule", cell: (p) => <Code>{p.rule_triggered}</Code> },
                { label: "Jurisdiction", cell: (p) => p.jurisdiction },
                { label: "Suppression version", cell: (p) => fmtNumber(p.suppression_version) },
                { label: "Time", cell: (p) => fmtTime(p.decided_at) },
              ]} />
          </Panel>
          <Panel title="Execution ledger" testId="execution-ledger" note="Every state change of a send, in order.">
            <DataTable caption="Execution ledger" testId="ledger-table" rows={d.execution_ledger} rowKey={(e) => e.entry_id} empty="No executions yet."
              columns={[
                { label: "Job", cell: (e) => <Code>{e.job_id}</Code> },
                { label: "From", cell: (e) => humanize(e.from_state) },
                { label: "To", cell: (e) => humanize(e.to_state) },
                { label: "Fencing token", cell: (e) => fmtNumber(e.fencing_token) },
                { label: "Reason", cell: (e) => (e.reason ? humanize(e.reason) : "None") },
                { label: "Time", cell: (e) => fmtTime(e.recorded_at) },
              ]} />
          </Panel>
          {pending ? (
            <ActionDialog testId="resolve-modal" title={confirming ? "Confirm this send?" : "Abort this send?"}
              confirmLabel={confirming ? "Mark as sent" : "Safe abort"} danger={!confirming}
              ready={reasonOk(reason)} onClose={() => setPending(null)}
              onConfirm={async () => {
                const { job_id, idempotency_key } = pending.item;
                const res = await controlApi.resolve(job_id, { action: pending.action, idempotency_key, reason: reason.trim() });
                setNotice(`${job_id} is ${res.state === "CONFIRMED" ? "confirmed as sent" : "aborted"}.`);
                await resource.reload();
              }}>
              <p>
                {confirming
                  ? "The provider says this message was sent. The job closes as sent."
                  : "The provider says this message was not sent. The job closes and is not retried."}
              </p>
              <p className="text-[14px] text-muted">Job <Code>{pending.item.job_id}</Code></p>
              <Field label="Reason" hint="At least 3 characters. Saved with the change." value={reason} onChange={setReason} testId="resolve-reason" />
            </ActionDialog>
          ) : null}
        </>
      )}
    </PageFrame>
  );
}
