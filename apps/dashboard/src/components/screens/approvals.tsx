"use client";
import { useState } from "react";
import { ActionDialog, Field } from "@/components/action-dialog";
import { PageFrame } from "@/components/page-frame";
import { Button, Code, DataTable, Empty, Facts, Panel, Status } from "@/components/ui";
import { controlApi } from "@/lib/control-api";
import { reasonOk, type Ticket, type TRIGGERS } from "@/lib/contract";
import { fmtClock, fmtDuration, fmtTime, humanize } from "@/lib/format";
import { isExpired } from "@/lib/rules";
import { useResource } from "@/lib/use-resource";

const ABOUT: Record<(typeof TRIGGERS)[number], string> = {
  MANUAL_AUTH_RECONSENT: "The owner has to give consent again",
  TWO_FACTOR_OWNER_VERIFY: "The owner has to pass 2FA or verification",
  COMPLIANCE_REVIEW_HOLD: "A jurisdiction or compliance rule put it on hold",
  UNKNOWN_SEND_RECONCILIATION: "The send result is not clear",
  CONSENT_CONFLICT: "Opt-in and opt-out records disagree",
  ACCOUNT_OWNERSHIP_MISMATCH: "Tenant and account do not match",
  REPEATED_SECURITY_FAILURES: "Too many security failures",
};
const isLive = (t: Ticket) => t.state === "OPEN" || t.state === "IN_REVIEW";
/** Review tokens last ten minutes (core_os/hitl/tokens.py). The API gives the issue time, not the end time. */
const TOKEN_MS = 10 * 60_000;
type Review = { token: string; expires_at: string };
type Pending = { ticket: Ticket; kind: "approve" | "abort" };

export function ApprovalsScreen() {
  const resource = useResource(controlApi.approvals);
  // One-time tokens stay in memory only: never in a URL, storage or a log.
  const [reviews, setReviews] = useState<Record<string, Review>>({});
  const [pending, setPending] = useState<Pending | null>(null);
  const [reason, setReason] = useState("");
  const [notice, setNotice] = useState<string | null>(null);
  const [issue, setIssue] = useState<{ id: string; busy: boolean; error: string | null } | null>(null);

  async function beginReview(t: Ticket) {
    setNotice(null);
    setIssue({ id: t.ticket_id, busy: true, error: null });
    try {
      const res = await controlApi.approvalAction(t.ticket_id, { action: "REQUEST_TOKEN" });
      if (res.review_token === null) throw new Error("The Control API did not return a review token.");
      const issued = Date.parse(res.audit.recorded_at);
      const review = { token: res.review_token, expires_at: new Date((Number.isNaN(issued) ? Date.now() : issued) + TOKEN_MS).toISOString() };
      setReviews((r) => ({ ...r, [t.ticket_id]: review }));
      setIssue(null);
      await resource.reload();
    } catch (err) {
      setIssue({ id: t.ticket_id, busy: false, error: err instanceof Error ? err.message : "The request failed." });
    }
  }

  async function decide({ ticket, kind }: Pending) {
    const review = reviews[ticket.ticket_id];
    if (kind === "approve") {
      if (isExpired(ticket.deadline, Date.now())) throw new Error("This ticket has expired. Refresh to see its final state.");
      if (!review || isExpired(review.expires_at, Date.now())) throw new Error("The review token has expired. Get a new one first.");
    }
    const res = await controlApi.approvalAction(ticket.ticket_id,
      kind === "approve" ? { action: "APPROVE", review_token: review!.token } : { action: "ABORT_RELEASE_LOCKS", reason: reason.trim() });
    const want = kind === "approve" ? "APPROVED" : "ABORTED";
    if (res.state !== want) throw new Error(`The ticket is now in state ${res.state}.`);
    setReviews(({ [ticket.ticket_id]: _used, ...rest }) => rest);
    setNotice(kind === "approve" ? "Approved. The action goes back through the gates."
      : res.locks_released === true ? "Aborted and locks released." : "Aborted. The lock release failed once and is being retried.");
    await resource.reload();
  }

  return (
    <PageFrame title="Approvals" intro="Seven situations always stop and wait for a person. Tickets abort on their own after 15 minutes." resource={resource} notice={notice}>
      {(d) => {
        const live = d.tickets.filter(isLive);
        const closed = d.tickets.filter((t) => !isLive(t));
        return (
          <>
            <Panel title="Waiting for you" testId="approval-queue">
              {live.length === 0 ? <Empty testId="approvals-empty">No open tickets.</Empty> : (
                <ul className="divide-y divide-line">
                  {live.map((t) => (
                    <TicketRow key={t.ticket_id} ticket={t} loadedAt={resource.loadedAt} review={reviews[t.ticket_id] ?? null}
                      issue={issue?.id === t.ticket_id ? issue : null} onReview={() => void beginReview(t)}
                      onDecide={(kind) => { setReason(""); setNotice(null); setPending({ ticket: t, kind }); }} />
                  ))}
                </ul>
              )}
            </Panel>
            <Panel title="The seven triggers" testId="trigger-list">
              <Facts rows={d.triggers.map((k) => ({
                label: ABOUT[k], testId: `trigger-${k}`, value: `${live.filter((t) => t.trigger === k).length} open`,
              }))} />
            </Panel>
            <Panel title="Closed tickets" testId="closed-tickets">
              <DataTable caption="Closed tickets" rows={closed} rowKey={(t) => t.ticket_id} rowTestId={(t) => `closed-${t.ticket_id}`} empty="No closed tickets reported."
                columns={[
                  { label: "Trigger", cell: (t) => humanize(t.trigger) },
                  { label: "Result", cell: (t) => <Status tone={t.state === "APPROVED" ? "good" : "neutral"}>{humanize(t.state)}</Status> },
                  { label: "Reviewer", cell: (t) => t.reviewer ?? "None" },
                  { label: "Subject", cell: (t) => <Code>{t.subject_ref}</Code> },
                  { label: "Opened", cell: (t) => fmtTime(t.opened_at) },
                ]} />
            </Panel>
            {pending ? (
              <ActionDialog testId="approval-modal" title={pending.kind === "approve" ? "Approve this action?" : "Abort and release locks?"}
                confirmLabel={pending.kind === "approve" ? "Approve" : "Abort and release locks"} danger={pending.kind === "abort"}
                ready={pending.kind === "approve" || reasonOk(reason)} onClose={() => setPending(null)} onConfirm={() => decide(pending)}>
                <p>{ABOUT[pending.ticket.trigger]}. {pending.kind === "approve"
                  ? "The held action continues, and still has to pass every gate."
                  : "The held action is dropped, and its account and prospect locks are released."}</p>
                <p className="text-[14px] text-muted">Subject <Code>{pending.ticket.subject_ref}</Code></p>
                {pending.kind === "abort" ? <Field label="Reason" hint="At least 3 characters. Saved with the ticket." value={reason} onChange={setReason} testId="approval-reason" /> : null}
              </ActionDialog>
            ) : null}
          </>
        );
      }}
    </PageFrame>
  );
}

function TicketRow({ ticket: t, loadedAt, review, issue, onReview, onDecide }: {
  ticket: Ticket; loadedAt: string | null; review: Review | null; issue: { busy: boolean; error: string | null } | null;
  onReview: () => void; onDecide: (kind: Pending["kind"]) => void;
}) {
  // Time left is measured at the last load, and says so. There is no ticking timer on this page.
  const left = loadedAt ? Date.parse(t.deadline) - Date.parse(loadedAt) : NaN;
  const expired = !(left > 0);
  return (
    <li className="py-5 first:pt-0 last:pb-0" data-testid={`ticket-${t.ticket_id}`}>
      <div className="flex flex-wrap items-start justify-between gap-x-8 gap-y-2">
        <div className="min-w-0">
          <h3 className="text-[17px] font-semibold">{ABOUT[t.trigger]}</h3>
          <p className="mt-0.5 text-[14px] text-muted">
            {humanize(t.state)}. Subject <Code>{t.subject_ref}</Code>
          </p>
        </div>
        <p className="tabular-nums md:text-right" data-testid={`ttl-${t.ticket_id}`}>
          <Status tone={expired ? "bad" : left < 5 * 60_000 ? "warn" : "neutral"}>{expired ? "Expired" : `${fmtDuration(left)} left when loaded`}</Status>
          <span className="block text-[13px] text-muted">Aborts at {fmtClock(t.deadline)}</span>
        </p>
      </div>
      <div className="mt-4 flex flex-wrap gap-3">
        <Button onClick={onReview} disabled={expired || issue?.busy} testId={`review-${t.ticket_id}`}>
          {issue?.busy ? "Working" : review ? "Get a new token" : "Get review token"}
        </Button>
        <Button variant="primary" onClick={() => onDecide("approve")} disabled={expired || !review} testId={`approve-${t.ticket_id}`}>Approve</Button>
        <Button onClick={() => onDecide("abort")} testId={`abort-${t.ticket_id}`}>Abort and release locks</Button>
      </div>
      {issue?.error ? <p role="alert" className="mt-3 text-[14px] text-alert" data-testid={`review-error-${t.ticket_id}`}>{issue.error}</p> : null}
      {review ? (
        <div className="mt-4 rounded-[12px] bg-canvas p-4 text-[14px]" data-testid={`token-${t.ticket_id}`}>
          <p className="tabular-nums">One-time token ready, valid until {fmtClock(review.expires_at)}. Approve uses it automatically.</p>
          <p className="mt-2 text-muted">To look at the held session first, use this token on the Tailscale review page:</p>
          <p className="mt-1 [overflow-wrap:anywhere]" data-testid={`token-value-${t.ticket_id}`}><Code>{review.token}</Code></p>
        </div>
      ) : null}
    </li>
  );
}
