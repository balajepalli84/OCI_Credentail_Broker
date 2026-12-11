import { Expander, Loading, PageHead, ago, useLive } from "../ui";

export default function Mailbox() {
  const { data } = useLive("api/dev/mailbox", { interval: 5000 });
  if (!data) return <Loading />;
  return (
    <>
      <PageHead title="Dev mailbox" sub="In OCI these go to the approvers' Notifications topic (ONS) or through OCI Email Delivery." />
      <div className="col">
        {data.length ? data.map((m, i) => (
          <Expander key={m.ts + i} open={i === 0}
                    title={<span className="row"><span className={`pill ${m.kind === "email" ? "st-active" : "st-pending"}`}>{m.kind === "email" ? "Email Delivery" : "ONS topic"}</span>{m.subject}</span>}
                    sub={`to ${m.to} · ${ago(m.ts)}`}>
            <pre className="code" style={{ background: "#f8fafd", color: "#16213e", border: "1px solid #dfe4ee" }}>{m.text}</pre>
          </Expander>
        )) : <div className="card empty">No messages yet.</div>}
      </div>
    </>
  );
}
