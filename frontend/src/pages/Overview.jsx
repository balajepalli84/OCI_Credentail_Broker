import { Link, useNavigate } from "react-router-dom";
import { Countdown, Expander, Loading, PageHead, Perms, RegionList, RiskPill, StatusPill, ago, useApp, useLive } from "../ui";

import GrantDashboard from "../components/GrantDashboard";
import { useExpiryClock } from "../ui";
import AdminOverview from "./AdminOverview";

export default function Overview() {
  const { me } = useApp();
  return me.is_admin || me.is_approver ? <AdminOverview me={me} /> : <RequesterOverview />;
}

function RequesterOverview() {
  const { me, limits, stats, openCredentials } = useApp();
  const mine = useLive("api/requests");
  const catalog = useLive("api/catalog", { interval: 0 });
  const nav = useNavigate();
  const now = useExpiryClock(mine.data?.map(r=>r.grant?.expires_at));
  if (!mine.data) return <Loading />;
  const active = mine.data.filter((r) => r.status === "active" && Date.parse(r.grant?.expires_at) > now);
  const stat = (k, v, s) => <div className="card stat"><div className="k">{k}</div><div className="v">{v ?? 0}</div>{s && <div className="s">{s}</div>}</div>;

  return (
    <div className="col">
      <PageHead title={`Welcome, ${me.name.split(" ")[0]}`} sub="Request, approve and use just-in-time access to OCI.">
        <Link className="btn primary" to="/new">+ Request access</Link>
      </PageHead>

      <div className="grid g4">
        {stat("Active grants", active.length, "credentials you can use now")}
        {stat("Pending requests", stats.pending, "waiting for approvers")}
        {me.is_approver ? stat("Awaiting your decision", stats.awaiting_me, "in the approver queue") : stat("All my requests", stats.total)}
        {stat("Max grant duration", `${limits.max_duration_hours}h`, `approval window ${limits.approval_timeout_hours}h`)}
      </div>

      <GrantDashboard personal />
      {active.length > 0 && (
        <Expander id="ov-active" title="Active access" sub={`${active.length} grant(s)`}>
          <table className="t">
            <tbody>
              {active.map((r) => (
                <tr key={r.id} className="click" onClick={() => nav(`/requests/${r.id}`)}>
                  <td data-label="Access"><Perms list={r.permissions} /><div className="small faint">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
                  <td><div className="xs faint">Ends in</div><Countdown until={r.grant.expires_at} /></td>
                  <td style={{ textAlign: "right" }}>
                    <button className="btn primary sm" onClick={(e) => { e.stopPropagation(); openCredentials(r); }}>Get credentials</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Expander>
      )}

      <Expander id="ov-templates" title="Quick start" sub="common requests, pre-filled with least privilege">
        <div className="grid g3">
          {(catalog.data?.templates || []).map((t) => (
            <button key={t.id} className="tpl" onClick={() => nav(`/new?template=${t.id}`)}>
              <div className="n">{t.name}</div>
              <div className="d">{t.description}</div>
              <div style={{ marginTop: 8 }}><Perms list={t.permissions} max={3} /></div>
            </button>
          ))}
        </div>
      </Expander>

      <Expander id="ov-recent" title="Recent requests" sub={`${mine.data.length} total`} right={<Link to="/requests" className="small">View all</Link>}>
        {mine.data.length ? (
          <table className="t">
            <thead><tr><th>Request</th><th>Access</th><th>Risk</th><th>Status</th><th>Submitted</th></tr></thead>
            <tbody>
              {mine.data.slice(0, 6).map((r) => (
                <tr key={r.id} className="click" onClick={() => nav(`/requests/${r.id}`)}>
                  <td data-label="Request" className="mono"><Link onClick={e => e.stopPropagation()} to={`/requests/${r.id}`}>{r.id}</Link></td>
                  <td data-label="Access"><Perms list={r.permissions} max={3} /><div className="small faint">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
                  <td data-label="Risk"><RiskPill r={r.risk} /></td><td data-label="Status"><StatusPill s={r.status} /></td>
                  <td data-label="Submitted" className="small muted">{ago(r.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : <div className="empty">No requests yet. Start with a <b>Quick start</b> template above.</div>}
      </Expander>

      <Expander id="ov-how" title="How it works" open={false}>
        <div className="grid g4">
          {[
            ["1. Request", "Pick a compartment, a verb and resource families or types. You see the exact IAM policy before you submit."],
            ["2. Approve", "The approver group is notified (OCI Notifications). They review risk and scope and decide in the portal."],
            ["3. Use", "On approval a time-bound policy is created. Get an RPST credential and paste the profile into ~/.oci/config."],
            ["4. Expire", "At the end of the window the policy is deleted and the secret destroyed. Every step is in the WORM log."],
          ].map(([t, d]) => <div key={t} className="card pad"><b>{t}</b><div className="small muted" style={{ marginTop: 4 }}>{d}</div></div>)}
        </div>
      </Expander>
    </div>
  );
}
