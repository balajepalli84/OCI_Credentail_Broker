import SearchSelect from "./SearchSelect";

export default function PermissionPicker({ catalog, permissions, onChange, limit }) {
  const rows = permissions.length ? permissions : [{verb:"read",resource:""}];
  const options = new Map();
  for (const service of catalog.services) {
    for (const name of [...service.families.map(f => f.name), ...service.resources]) {
      if (!options.has(name)) options.set(name, {value:name, label:`${service.name} · ${name}`});
    }
  }
  const update = (index, patch) => onChange(rows.map((row, i) => i === index ? {...row,...patch} : row));
  return <div className="col">{rows.map((p,i) => <div className="statement-row" key={i}>
    <label className="field">Verb<select value={p.verb} onChange={e=>update(i,{verb:e.target.value})}>
      {catalog.verbs.map(v=><option key={v.name} value={v.name}>{v.label}</option>)}</select></label>
    <SearchSelect label="OCI service and resource" value={p.resource} options={[...options.values()]} onChange={resource=>update(i,{resource})} />
    {rows.length > 1 && <button type="button" className="btn sm" aria-label={`Remove statement ${i+1}`} onClick={()=>onChange(rows.filter((_,n)=>n!==i))}>Remove</button>}
  </div>)}
    <div><button type="button" className="btn sm" disabled={rows.length >= limit || rows.some(r=>!r.resource)} onClick={()=>onChange([...rows,{verb:"read",resource:""}])}>Add statement</button></div>
  </div>;
}
