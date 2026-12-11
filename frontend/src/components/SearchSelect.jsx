import { useRef, useState } from "react";

export default function SearchSelect({ label, value, options, onChange, placeholder = "Choose an option" }) {
  const menu = useRef(null);
  const search = useRef(null);
  const [query, setQuery] = useState("");
  const selected = options.find(option => option.value === value);
  const filtered = options.filter(option => option.label.toLowerCase().includes(query.trim().toLowerCase()));
  function close() {
    menu.current.open = false;
    menu.current.querySelector("summary").focus();
  }
  return <div className="field"><span>{label}</span>
    <details ref={menu} className="search-select" onBlur={e => {
      if (!e.currentTarget.contains(e.relatedTarget)) menu.current.open = false;
    }} onToggle={e => { if (e.currentTarget.open) { setQuery(""); search.current?.focus(); } }}
    onKeyDown={e => { if (e.key === "Escape") { e.preventDefault(); close(); } }}>
      <summary aria-label={label}>{selected?.label || placeholder}</summary>
      <div className="search-options">
        <input className="input" ref={search} type="search" aria-label={`Filter ${label}`} placeholder="Type to filter" value={query} onChange={e => setQuery(e.target.value)} />
        <div>{filtered.map(option => <button type="button" key={option.value} aria-pressed={option.value === value}
          onClick={() => { onChange(option.value); close(); }}>{option.label}</button>)}
        {!filtered.length && <p className="small muted">No matches</p>}</div>
      </div>
    </details></div>;
}
