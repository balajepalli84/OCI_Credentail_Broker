import GrantDashboard from "../components/GrantDashboard";
import { Link } from "react-router-dom";
import { Expander, Loading, PageHead, Perms, StatusPill, useApp, useLive } from "../ui";

function RequestRows({ feed, administrative, email }) {
  if (feed.error) return <p role="alert">{feed.error.message}</p>;
  if (!feed.data) return <Loading />;
  const rows = administrative ? feed.data.filter(r =>
    [r.decided_by, r.ended_by, ...r.approvals.map(a => a.by)].some(actor => actor?.toLowerCase() === email.toLowerCase())
  ) : feed.data;
  if (!rows.length) return <p className="empty">{administrative ? "No recent decisions or revocations by you." : "You have no access requests."}</p>;
  return <table className="t"><thead><tr><th>Request</th>{administrative && <th>Requester</th>}<th>Access</th><th>Decision</th><th>Current status</th></tr></thead>
    <tbody>{rows.map(r => <tr key={r.id}><td><Link to={`/requests/${r.id}`}>{r.id}</Link></td>
      {administrative && <td>{r.requester_email}</td>}<td><Perms list={r.permissions} /><div className="small muted">{r.compartment_path}</div></td>
      <td>{r.status === "denied" ? "Denied" : r.admin_override ? "Admin override" : r.approvals.length >= r.required_approvals ? "Approved" : r.approvals.length ? "Partially approved" : "No decision"}</td><td><StatusPill s={r.status} /></td></tr>)}</tbody>
  </table>;
}

export default function AdminOverview({ me, embedded = false }) {

  const activity = useLive("api/requests?scope=all");
  const mine = useLive("api/requests");
  return <div className="col">{!embedded && <PageHead title="Access overview">{me.is_admin && <Link className="btn" to="/admin/guardrails">Guardrails</Link>}<Link className="btn primary" to="/new">Request access</Link></PageHead>}
    <Expander id="overview-reviewer" title="Administrative overview" sub="All request statistics and your recent decisions">
      <GrantDashboard />
      <RequestRows feed={activity} administrative email={me.email} />
    </Expander>
    <Expander id="overview-personal" open={false} title="My access requests" sub="Requests you submitted for approval">
      <GrantDashboard personal />
      <RequestRows feed={mine} />
    </Expander></div>;
}
