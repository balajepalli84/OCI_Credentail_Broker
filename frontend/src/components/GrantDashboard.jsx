import { useState } from "react";
import { Loading, useLive } from "../ui";
import SearchSelect from "./SearchSelect";
import "./dashboard.css";

const colors = ["#2957d6","#008478","#b65913","#7945b0","#ae3163","#37749b","#657384"];
function Donut({ title, slices, unit }) {
  const total = slices.reduce((sum, slice) => sum + slice.count, 0);
  let cumulative = 0;
  const stops = slices.filter(s=>s.count).map(slice => {
    const start = cumulative;
    cumulative += 100 * slice.count / total;
    return `${slice.color} ${start}% ${cumulative}%`;
  });
  return <section className="chart-panel"><h3>{title}</h3><div className="chart-layout">
    <div className="donut" aria-hidden="true" style={{background:stops.length ? `conic-gradient(${stops.join(",")})` : "#e5eaf1"}}>
      <div><strong>{total}</strong><small>{unit}</small></div></div>
    <ul aria-label={title}>{slices.map(slice=><li key={slice.label}>
      <i style={{background:slice.color}} /><span>{slice.label}</span><b>{slice.count}</b></li>)}</ul>
  </div></section>;
}

export default function GrantDashboard({personal = false}) {
  const {data,error,reload} = useLive(`api/dashboard?personal=${personal}`);
  const [kind,setKind] = useState("all");
  const [id,setId] = useState("");
  if (error) return <p role="alert">{error.message} <button className="btn" onClick={reload}>Retry</button></p>;
  if (!data) return <Loading />;
  const choices = data.filter(s=>kind==="all" || s.root===(kind==="root"));
  const rows = choices.filter(s=>!id || s.id===id);
  const states = {};
  for (const row of rows) for (const [status,count] of Object.entries(row.statuses)) states[status]=(states[status] || 0)+count;
  const grants = rows.reduce((n,r)=>n+r.active_grants,0);
  const root = rows.reduce((n,r)=>n+(r.root?r.active_grants:0),0);
  const byScope = rows.filter(r=>r.active_grants).sort((a,b)=>b.active_grants-a.active_grants);
  const slices = byScope.slice(0,6).map((scope,i)=>({label:scope.root?"Tenancy root":scope.name,count:scope.active_grants,color:colors[i]}));
  if (byScope.length>6) slices.push({label:"Other compartments",count:byScope.slice(6).reduce((n,r)=>n+r.active_grants,0),color:colors[6]});
  const labels = {pending:"Pending",active:"Active",revoked:"Revoked",expired:"Expired",denied:"Denied",cancelled:"Cancelled",failed:"Failed"};
  const statusSlices = Object.entries(labels).map(([key,label],i)=>({label,count:states[key]||0,color:colors[i]})).filter(s=>s.count);
  const metrics = [["Active grants",grants],["Compartment grants",grants-root],["Root grants",root],["Pending requests",states.pending||0],["Approved requests",rows.reduce((n,r)=>n+r.approved,0)]];
  return <div className="grant-dashboard">
    <div className="dashboard-filters"><label className="field">Scope type<select value={kind} onChange={e=>{setKind(e.target.value);setId("")}}>
      <option value="all">All scopes</option><option value="compartment">Compartments</option><option value="root">Tenancy root</option></select></label>
      <SearchSelect label="Scope" value={id} options={[{value:"",label:"All matching scopes"},...choices.map(s=>({value:s.id,label:s.root?"Tenancy root":s.name}))]} onChange={setId} />
    </div>
    <div className="metric-strip">{metrics.map(([label,count],i)=><div key={label} style={{borderTopColor:colors[i]}}><strong>{count}</strong><span>{label}</span></div>)}</div>
    <div className="chart-pair"><Donut title="Active grants by scope" slices={slices} unit="grants" />
      <Donut title="Requests by status" slices={statusSlices} unit="requests" /></div>
  </div>;
}
