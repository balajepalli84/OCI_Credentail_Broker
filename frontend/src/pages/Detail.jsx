import ExtendAccess from "../components/ExtendAccess";
import RevokeAccess from "../components/RevokeAccess";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api } from "../api";
import { useExpiryClock, Countdown, Expander, Loading, PageHead, Perms, PolicyBlock, RiskPill, StatusPill, eventLabel, fmtDate, useApp, useLive } from "../ui";
import { eligibleReviewer, QuickReview } from "./Approvals";

function Stepper({ r }) {
  const ended = ["expired", "revoked"].includes(r.status);
  const bad = ["denied", "failed", "cancelled"].includes(r.status) || (r.status === "expired" && !r.grant);
  const steps = [
    { label: "Submitted", done: true },
    { label: r.status === "denied" ? "Denied" : r.status === "cancelled" ? "Cancelled" : r.admin_override ? "Admin override" : r.required_approvals > 1 ? `Approved (${r.approvals.length}/${r.required_approvals})` : "Approved",
      done: !!r.grant || ended, bad: r.status === "denied" || r.status === "cancelled" || (r.status === "expired" && !r.grant), cur: r.status === "pending" },
    { label: r.status === "failed" ? "Provisioning failed" : "Active", done: !!r.grant && (r.status === "active" || ended), cur: r.status === "active", bad: r.status === "failed" },
    { label: r.status === "revoked" ? "Revoked" : "Expired", done: ended && !!r.grant },
  ];
  return (
    <div className="stepper" aria-label="Request state">
      {steps.map((s, i) => (
        <div key={i} style={{ display: "contents" }}>
          {i > 0 && <div className={`bar ${s.done ? "done" : ""}`} />}
          <div className={`st ${s.bad ? "bad" : s.done ? "done" : s.cur ? "cur" : ""}`}>
            <span className="dot">{s.bad ? "✕" : s.done ? "✓" : i + 1}</span>{s.label}
          </div>
        </div>
      ))}
      {bad && null}
    </div>
  );
}

export default function Detail({ from }) {
  const { id } = useParams();
  const { me, toast, openCredentials, refreshStats } = useApp();
  const req = useLive(`api/requests/${id}`, { interval: 15000 });
  const audit = useLive(`api/requests/${id}/audit`, { interval: 30000 });
  const nav = useNavigate();
  const now = useExpiryClock([req.data?.grant?.expires_at]);
  if (req.error) return <div className="card pad"><h2>Not found</h2><p className="muted">{req.error.message}</p><Link to="/">Back</Link></div>;
  if (!req.data) return <Loading />;
  const r = req.data.status === "active" && Date.parse(req.data.grant?.expires_at) <= now
    ? { ...req.data, status: "expired" } : req.data;
  const owner = r.requester_email === me.email.toLowerCase();
  const g = r.grant;
  const reload = () => { req.reload(); audit.reload(); refreshStats(); };
  const act = async (path, body, ok) => {
    try { await api(path, { method: "POST", body }); toast(ok, "ok"); reload(); } catch (e) { toast(e.message, "bad"); }
  };

  let banner;
  if (r.status === "active" && g) {
    banner = (
      <div className="banner ok">
        <div className="grow"><h2>{owner ? "Your access is active" : "Access is active"}</h2>
          <div className="small muted">Approved by {r.decided_by}. Ends {fmtDate(g.expires_at)}.</div></div>
        <div><div className="xs muted">Time left</div><Countdown until={g.expires_at} /></div>
        {owner && <button className="btn primary lg" onClick={() => openCredentials(r)}>Get CLI credentials</button>}
        {owner && <ExtendAccess key={r.id} request={r} />}
        <RevokeAccess request={r} owner={owner} onDone={reload} />
      </div>);
  } else if (r.status === "pending") {
    banner = (
      <div className="banner warn">
        <div className="grow"><h2>Waiting for approval</h2>
          <div className="small muted">{r.approvals.length} of {r.required_approvals} approval(s). {r.required_approvals > 1 && r.approvals.length > 0 && "Waiting for an admin. "}Expires unanswered {fmtDate(r.approval_deadline)}.</div></div>
        {owner && <button className="btn danger" onClick={() => act(`api/requests/${r.id}/cancel`, {}, "Request cancelled")}>Cancel request</button>}
      </div>);
  } else if (r.status === "denied" || r.status === "failed") {
    banner = <div className="banner bad"><div className="grow"><h2>{r.status === "denied" ? "Request denied" : "Provisioning failed"}</h2>
      <div>{r.status === "denied" ? `${r.decided_by}: “${r.decision_comment}”` : r.ended_reason}</div></div>
      {owner && <button className="btn" onClick={() => nav(`/new?clone=${r.id}`)}>Request again</button>}</div>;
  } else {
    banner = <div className="banner info"><div className="grow"><h2>Request {r.status}</h2><div className="small muted">{r.ended_reason}</div></div>
      {owner && <button className="btn" onClick={() => nav(`/new?clone=${r.id}`)}>Request again</button>}</div>;
  }

  return (
    <>
      <PageHead crumb={<Link to={from === "approvals" ? "/approvals" : "/requests"}>← {from === "approvals" ? "Approvals" : "My requests"}</Link>}
                title={<span className="row wrap">Access request <span className="mono faint" style={{ fontSize: 14 }}>{r.id}</span><StatusPill s={r.status} /><RiskPill r={r.risk} /></span>} />
      <div className="card pad" style={{ marginBottom: 14 }}><Stepper r={r} /></div>
      {banner}
      <div className="wizard">
        <div className="col">
          {eligibleReviewer(me, r) && r.status === "pending" && (
            <Expander title="Your decision" sub="approver" id="dt-decide">
              <QuickReview r={r} me={me} onDone={reload} />
            </Expander>
          )}
          <Expander title="Request details" id="dt-details">
            <dl className="kv">
              {r.extension_of && <><dt>Extension of</dt><dd><Link to={`/requests/${r.extension_of}`}>{r.extension_of}</Link></dd></>}
              <dt>Requester</dt><dd>{r.requester_name} &lt;{r.requester_email}&gt;</dd>
              <dt>Regions</dt><dd>{r.regions?.length ? r.regions.join(", ") : "Legacy request without regional restrictions"}</dd>
              <dt>Compartment</dt><dd>{r.compartment_path}<div className="xs faint mono">{r.compartment_id}</div></dd>
              <dt>Permissions</dt><dd><Perms list={r.permissions} /></dd>
              <dt>Duration</dt><dd>{r.duration_hours} hours</dd>
              <dt>Justification</dt><dd>{r.justification}</dd>
              <dt>Ticket</dt><dd>{r.ticket || "—"}</dd>
              <dt>Risk</dt><dd><RiskPill r={r.risk} /> <span className="small faint">{r.risk_reasons.join(" · ")}</span></dd>
              <dt>Submitted</dt><dd>{fmtDate(r.created_at)}</dd>
              {g && <><dt>Key fingerprint</dt><dd className="mono small">{g.key_fingerprint}</dd>
                <dt>Retrievals</dt><dd>{g.retrievals}{g.last_retrieved_at ? ` · last ${fmtDate(g.last_retrieved_at)}` : ""}</dd></>}
            </dl>
          </Expander>
          <Expander title={g ? "Active IAM policy" : "IAM policy preview"} sub={g ? g.policy_name : "not created yet"} open={false} id="dt-policy">
            <PolicyBlock statements={g ? g.statements : r.preview_statements} />
          </Expander>
        </div>
        <aside className="col">
          <Expander title="State history" sub={`${r.history.length} transitions`} id="dt-hist">
            <ul className="timeline">
              {r.history.map((h, i) => (
                <li key={i}><div style={{ fontWeight: 650, textTransform: "capitalize" }}>{h.status}</div>
                  <div className="xs faint">{h.by} · {fmtDate(h.at)}</div>{h.note && <div className="small muted">{h.note}</div>}</li>
              ))}
            </ul>
          </Expander>
          <Expander title="Transaction log (WORM)" open={false} id="dt-worm"
                    right={audit.data && <span className={`verified ${audit.data.verified ? "" : "no"}`}>{audit.data.verified ? "✓ Chain verified" : "✕ Integrity problem"}</span>}>
            {audit.data ? (
              <ul className="timeline">
                {audit.data.events.map((e) => (
                  <li key={e.seq}><div style={{ fontWeight: 650 }}>{eventLabel(e.type)}</div>
                    <div className="xs faint">#{e.seq} · {e.actor} · {fmtDate(e.ts)}</div>
                    <div className="xs faint mono" title={e.hash}>hash {e.hash.slice(0, 16)}…</div></li>
                ))}
              </ul>
            ) : <Loading />}
          </Expander>
        </aside>
      </div>
    </>
  );
}
