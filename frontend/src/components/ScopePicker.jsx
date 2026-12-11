import SearchSelect from "./SearchSelect";

export default function ScopePicker({ items, selected, onChange }) {
  const root = items.find(({ is_tenancy }) => is_tenancy);
  const compartments = items.filter(item => !item.is_tenancy);
  return (
    <>
      <div className="seg" aria-label="Scope type">
        <button type="button" className={!selected?.is_tenancy ? "on" : ""} aria-pressed={!selected?.is_tenancy}
          onClick={() => { if (selected?.is_tenancy) onChange(""); }}>Compartment</button>
        <button type="button" className={selected?.is_tenancy ? "on" : ""} aria-pressed={Boolean(selected?.is_tenancy)}
          disabled={!root} onClick={() => onChange(root.id)}>Tenancy root</button>
      </div>
      {!selected?.is_tenancy && (
        <div className="scope-fields">
          <SearchSelect label="Compartment" options={compartments.map(c => ({value:c.id,label:c.path}))}
            value={selected?.id || ""} onChange={onChange} placeholder="Choose a compartment" />
        </div>
      )}
      {!root && <p className="small muted">Tenancy root is unavailable under the current grant settings.</p>}
      {!items.length && <p className="small muted">No scopes are currently available for access requests.</p>}
    </>
  );
}
