import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Expander, Loading, PageHead, Perms, RegionList, RiskPill, Segmented, StatusPill, ago, useLive } from "../ui";

const GROUPS = {
  all: () => true,
  pending: (r) => r.status === "pending",
  active: (r) => r.status === "active",
  closed: (r) => !["pending", "active"].includes(r.status),
};

export default function Requests({ adminView = false }) {
  const { data } = useLive(adminView ? "api/admin/requests" : "api/requests");
  const [group, setGroup] = useState("all");
  const [risk, setRisk] = useState("");
  const nav = useNavigate();
  if (!data) return <Loading />;
  const rows = data.filter(GROUPS[group]).filter((r) => !risk || r.risk === risk);
  const count = (g) => data.filter(GROUPS[g]).length;
  return (
    <>
      {!adminView && <PageHead title="My requests" sub="Everything you asked for, newest first."><Link className="btn primary" to="/new">+ Request access</Link></PageHead>}
      <div className="toolbar">
        <label>Risk</label>
        <select value={risk} onChange={(e) => setRisk(e.target.value)} aria-label="Risk filter">
          <option value="">All risk levels</option>{["low", "medium", "high", "critical"].map((r) => <option key={r}>{r}</option>)}
        </select>
        <Segmented value={group} onChange={setGroup} options={[
          { value: "all", label: "All", count: count("all") }, { value: "pending", label: "Pending", count: count("pending") },
          { value: "active", label: "Active", count: count("active") }, { value: "closed", label: "Closed", count: count("closed") }]} />
        {risk && <span className="chip">Risk: <b>{risk}</b><button onClick={() => setRisk("")} aria-label="Clear risk filter">×</button></span>}
      </div>
      <Expander title="Requests" sub={`${rows.length} shown`} flat>
        {rows.length ? (
          <table className="t">
            <thead><tr><th>Request</th>{adminView && <th>Requester</th>}<th>Access</th><th>Duration</th><th>Risk</th><th>Status</th><th>Submitted</th>{!adminView && <th />}</tr></thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id} className="click" onClick={() => nav(`/requests/${r.id}`)}>
                  <td data-label="Request" className="mono"><Link onClick={e => e.stopPropagation()} to={`/requests/${r.id}`}>{r.id}</Link></td>{adminView && <td data-label="Requester">{r.requester_email}</td>}
                  <td data-label="Access"><Perms list={r.permissions} max={3} /><div className="small faint">{r.compartment_path}</div><div className="small muted"><RegionList regions={r.regions} /></div></td>
                  <td data-label="Duration">{r.duration_hours}h</td><td data-label="Risk"><RiskPill r={r.risk} /></td><td data-label="Status"><StatusPill s={r.status} /></td>
                  <td data-label="Submitted" className="small muted">{ago(r.created_at)}</td>
                  {!adminView && <td><button className="btn sm" title="Request the same access again" onClick={(e) => { e.stopPropagation(); nav(`/new?clone=${r.id}`); }}>Request again</button></td>}
                </tr>
              ))}
            </tbody>
          </table>
        ) : <div className="empty">Nothing here.</div>}
      </Expander>
    </>
  );
}
