import { Fragment, useState } from "react";
import { useNavigate } from "react-router-dom";
import { api } from "../api";
import { Expander, Loading, PageHead, Perms, RegionList, PolicyBlock, RiskPill, Segmented, StatusPill, ago, fmtDate, useApp, useLive } from "../ui";

export default function Approvals() {
  const { me, refreshStats } = useApp();
  const pending = useLive("api/requests?scope=pending", { interval: 15000 });
  const all = useLive("api/requests?scope=approved", { interval: 30000 });
  const [tab, setTab] = useState("waiting");
  const [openRow, setOpenRow] = useState(null);
  const nav = useNavigate();
  if (!pending.data || !all.data) return <Loading />;
  const waiting = pending.data;
  const decided = all.data;
  const rows = tab === "waiting" ? waiting : decided;
  const reload = () => { pending.reload(); all.reload(); refreshStats(); };

  return (
    <>
      <PageHead title="Approvals" sub="Review requested permissions, scope and duration before deciding." />
      <div className="toolbar">
        <Segmented value={tab} onChange={(v) => { setTab(v); setOpenRow(null); }} options={[
          { value: "waiting", label: "Waiting", count: waiting.length }, { value: "decided", label: "Approved by me", count: decided.length }]} />
      </div>
      <Expander title={tab === "waiting" ? "Waiting for a decision" : "Approved by me"} sub={`${rows.length}`} flat>
        {rows.length ? (
          <table className="t">
            <thead><tr><th style={{ width: 36 }} /><th>Request</th><th>Requester</th><th>Access</th><th>Risk</th><th>Status</th><th>{tab === "waiting" ? "Expires" : "Submitted"}</th></tr></thead>
            <tbody>
              {rows.map((r) => (
                <Fragment key={r.id}>
                  <tr>
                    <td data-label="Review"><button type="button" className="exp-toggle" aria-expanded={openRow === r.id}
                      aria-label={`Review ${r.id}`} onClick={() => setOpenRow(openRow === r.id ? null : r.id)}>
                      {openRow === r.id ? "−" : "+"}
                    </button></td>
                    <td data-label="Request"><span className="mono">{r.id}</span><div className="xs faint">{r.duration_hours}h · {r.admin_override ? "Admin override" : `${r.approvals.length}/${r.required_approvals} approvals`}</div></td>
                    <td data-label="Requester">{r.requester_name}<div className="xs faint">{r.requester_email}</div></td>
                    <td data-label="Access"><Perms list={r.permissions} max={3} /><div className="small faint">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
                    <td data-label="Risk"><RiskPill r={r.risk} /></td><td data-label="Status"><StatusPill s={r.status} /></td>
                    <td data-label={tab === "waiting" ? "Expires" : "Submitted"} className="small muted">{tab === "waiting" ? fmtDate(r.approval_deadline) : ago(r.created_at)}</td>
                  </tr>
                  {openRow === r.id && (
                    <tr className="detail"><td /><td colSpan={6}>
                      <QuickReview r={r} me={me} onDone={reload} onOpen={() => nav(`/approvals/${r.id}`)} />
                    </td></tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        ) : <div className="empty">{tab === "waiting" ? "No requests are waiting for approval." : "No decisions yet."}</div>}
      </Expander>
    </>
  );
}

export function eligibleReviewer(me, r) {
  if (r.eligible_reviewer !== undefined) return r.eligible_reviewer;
  if (r.required_approvals > 1) return me.is_admin || (me.is_approver && !r.approvals.length);
  return me.is_approver || (me.is_admin && r.extension_of);
}

export function QuickReview({ r, me, onDone, onOpen }) {
  const { toast, mode } = useApp();
  const [comment, setComment] = useState("");
  const [dur, setDur] = useState(r.duration_hours);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const own = r.requester_email === me.email.toLowerCase();
  const already = r.approvals.some((approval) => approval.by.toLowerCase() === me.email.toLowerCase());
  const direct = mode === "dev" && me.is_admin && r.required_approvals > 1 && !r.approvals.length;
  const canDecide = eligibleReviewer(me, r) && r.status === "pending" && !own && !already;
  const decide = async (decision) => {
    if (comment.trim().length < 5) return setError("Enter a decision justification of at least 5 characters.");
    setError("");
    setBusy(true);
    try {
      const res = await api(`api/requests/${r.id}/decision`, { method: "POST", body: { decision, comment, duration_hours: dur } });
      toast(res.status === "active" ? `Approved – grant provisioned for ${r.requester_name}` :
        res.status === "pending" ? "Approval recorded – admin approval is required" :
        res.status === "failed" ? "Approval recorded. Provisioning failed." : "Request denied.", res.status === "failed" ? "bad" : "ok");
      onDone();
    } catch (e) { setError(e.message); } finally { setBusy(false); }
  };
  return (
    <div className="grid g2" style={{ alignItems: "start" }}>
      <div className="col" style={{ gap: 8 }}>
        {error && <p className="err" role="alert">{error}</p>}
        {r.extension_of && <p>Extension of {r.extension_of}. Previous end: {fmtDate(r.previous_expiry)}. Requested end: {fmtDate(r.policy_expires_at)}.</p>}
        <div><span className="small muted">Justification</span><div>{r.justification}</div></div>
        <div className="row wrap small"><span className="muted">Ticket:</span> {r.ticket || "—"}
          {r.risk_reasons.length > 0 && <><span className="muted">· Risk factors:</span> {r.risk_reasons.join(", ")}</>}</div>
        <details className="credential-detail"><summary>IAM policy</summary>
          <PolicyBlock statements={r.grant ? r.grant.statements : r.preview_statements} />
        </details>
        {onOpen && <button className="btn link" style={{ alignSelf: "flex-start" }} onClick={onOpen}>Open full request</button>}
      </div>
      <div className="col" style={{ gap: 8 }}>
        {canDecide ? (
          <>
            <div className="field"><label>{r.extension_of ? "Extend by" : "Grant for"}</label>
              <select value={dur} onChange={(e) => setDur(Number(e.target.value))}>
                {[...new Set([1, 2, 4, 8, 12, r.duration_hours])].filter((d) => d <= r.duration_hours)
                  .sort((first, second) => second - first)
                  .map((d) => <option key={d} value={d}>{d} {d === 1 ? "hour" : "hours"}{d === r.duration_hours ? " (as requested)" : ""}</option>)}
              </select></div>
            <div className="field"><label htmlFor={`justification-${r.id}`}>Decision justification</label><textarea id={`justification-${r.id}`} required minLength={5} maxLength={1000} value={comment} onChange={(e) => setComment(e.target.value)} placeholder="Explain your decision (at least 5 characters)" /></div>
            <div className="row">
              <button className="btn primary grow" disabled={busy || comment.trim().length < 5} onClick={() => decide(direct ? "override" : "approve")}>{direct ? "Override manager and approve" : "Approve"}</button>
              <button className="btn danger grow" disabled={busy || comment.trim().length < 5} onClick={() => decide("deny")}>Deny</button>
            </div>
          </>
        ) : (
          <div className="banner info small">{own ? "This is your own request – another approver must decide (separation of duties)."
            : already ? "You approved this request."
            : `Decided: ${r.status}${r.decided_by ? ` by ${r.decided_by}` : ""}${r.decision_comment ? ` – “${r.decision_comment}”` : ""}`}</div>
        )}
      </div>
    </div>
  );
}
