import { Fragment, useState } from "react";
import { Link } from "react-router-dom";
import { Expander, Loading, PageHead, eventLabel, fmtDate, useLive } from "../ui";

const fields = { "": "All fields", seq: "Sequence", ts: "Time", type: "Event", actor: "Actor", request_id: "Request", ip: "Source IP", details: "Details", user_agent: "User agent", id: "Event ID", hash: "Hash", prev_hash: "Previous hash" };
const initial = { field: "", q: "", start: "", end: "", category: "" };

export default function Audit({ adminView = false }) {
  const [draft, setDraft] = useState(initial);
  const [filters, setFilters] = useState(initial);
  const [pages, setPages] = useState([]);
  const [open, setOpen] = useState(null);
  const query = new URLSearchParams({ field: filters.field, q: filters.q, category: filters.category });
  for (const key of ["start", "end"]) {
    if (filters[key]) query.set(key, new Date(filters[key]).getTime() / 1000 + (key === "end" ? 59.999 : 0));
  }
  if (pages.length) query.set("before", pages[pages.length - 1]);
  const { data, error } = useLive("api/audit/search?" + query, { interval: pages.length ? 0 : 30000 });
  const rows = data?.items || [];
  function apply(next) {
    setDraft(next); setFilters(next); setPages([]); setOpen(null);
  }
  const change = (name) => (e) => setDraft({ ...draft, [name]: e.target.value });
  return (
    <>
      {!adminView && <PageHead title="Audit log" sub="Search broker activity and expand an event to inspect its full record." />}
      <form className="audit-filters card pad" onSubmit={(e) => { e.preventDefault(); apply(draft); }}>
        <label>Category<select value={draft.category} onChange={change("category")}>{["", "request", "grant", "credentials", "auth", "admin"].map(c => <option key={c} value={c}>{c || "All categories"}</option>)}</select></label>
        <label>Search field<select value={draft.field} onChange={change("field")}>{Object.entries(fields).map(([key,label]) => <option key={key} value={key}>{label}</option>)}</select></label>
        <label>Contains<input className="input" type="search" value={draft.q} onChange={change("q")} /></label>
        <label>From (local time)<input className="input" type="datetime-local" value={draft.start} max={draft.end} onChange={change("start")} /></label>
        <label>Through (local time)<input className="input" type="datetime-local" value={draft.end} min={draft.start} onChange={change("end")} /></label>
        <div className="row wrap"><button className="btn primary">Search</button><button type="button" className="btn" onClick={() => apply(initial)}>Clear</button></div>
      </form>
      <Expander title="Transactions" sub={data ? rows.length + " shown" : ""} flat>
        {error ? <p className="err pad" role="alert">{error.message}</p> : !data ? <Loading /> : !rows.length ? <div className="empty">No matching events.</div> :
        <table className="t">
          <thead><tr><th style={{ width: 36 }} /><th>#</th><th>Time</th><th>Event</th><th>Actor</th><th>Request</th><th>Source IP</th></tr></thead>
          <tbody>
            {rows.map((e) => (
              <Fragment key={e.seq}>
                <tr className="click" onClick={() => setOpen(open === e.seq ? null : e.seq)}>
                  <td data-label="Details"><button type="button" className="exp-toggle" aria-expanded={open === e.seq} aria-label={`Event ${e.seq} details`}>{open === e.seq ? "−" : "+"}</button></td>
                  <td data-label="Sequence" className="mono small">{e.seq}</td><td data-label="Time" className="small">{fmtDate(e.ts)}</td><td data-label="Event">{eventLabel(e.type)}</td>
                  <td data-label="Actor" className="small"><button className="btn link small" onClick={(ev) => { ev.stopPropagation(); apply({ ...filters, field: "actor", q: e.actor }); }}>{e.actor}</button></td>
                  <td data-label="Request" className="mono small">{e.request_id ? <Link to={`/approvals/${e.request_id}`} onClick={(ev) => ev.stopPropagation()}>{e.request_id}</Link> : "—"}</td>
                  <td data-label="Source IP" className="small faint">{e.ip || "—"}</td>
                </tr>
                {open === e.seq && (
                  <tr className="detail"><td /><td colSpan={6}>
                    <pre className="code">{JSON.stringify(e, null, 2)}</pre>
                  </td></tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>}
        <div className="row pad"><button className="btn" disabled={!pages.length} onClick={() => setPages(pages.slice(0,-1))}>Previous</button><span>Page {pages.length + 1}</span><button className="btn" disabled={!data?.next} onClick={() => setPages([...pages, data.next])}>Next</button></div>
      </Expander>
    </>
  );
}
