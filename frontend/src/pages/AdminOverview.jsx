import GrantDashboard from "../components/GrantDashboard";
import { Link } from "react-router-dom";
import { Expander, Loading, PageHead, Perms, RegionList, StatusPill, useApp, useLive } from "../ui";

function RequestRows({ feed, administrative }) {
  if (feed.error) return <p role="alert">{feed.error.message}</p>;
  if (!feed.data) return <Loading />;
  const rows = feed.data;
  if (!rows.length) return <p className="empty">{administrative ? "No requests have been submitted." : "You have no access requests."}</p>;
  return <table className="t"><thead><tr><th>Request</th>{administrative && <th>Requester</th>}<th>Access</th><th>Decision</th><th>Current status</th></tr></thead>
    <tbody>{rows.map(r => <tr key={r.id}><td data-label="Request"><Link to={`/requests/${r.id}`}>{r.id}</Link></td>
      {administrative && <td data-label="Requester">{r.requester_email}</td>}<td data-label="Access"><Perms list={r.permissions} /><div className="small muted">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
      <td data-label="Decision">{r.status === "denied" ? "Denied" : r.admin_override ? "Admin override" : r.approvals.length >= r.required_approvals ? "Approved" : r.approvals.length ? "Partially approved" : "No decision"}</td><td data-label="Current status"><StatusPill s={r.status} /></td></tr>)}</tbody>
  </table>;
}

export default function AdminOverview({ me, embedded = false }) {

  const activity = useLive("api/requests?scope=all");
  const mine = useLive("api/requests");
  return <div className="col">{!embedded && <PageHead title="Access overview">{me.is_admin && <Link className="btn" to="/admin/guardrails">Guardrails</Link>}<Link className="btn primary" to="/new">Request access</Link></PageHead>}
    <Expander id="overview-reviewer" title="Administrative overview" sub="All request statistics and recent requests">
      <GrantDashboard />
      <RequestRows feed={activity} administrative />
    </Expander>
    <Expander id="overview-personal" open={false} title="My access requests" sub="Requests you submitted for approval">
      <GrantDashboard personal />
      <RequestRows feed={mine} />
    </Expander></div>;
}
