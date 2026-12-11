import { useLocation, useNavigate } from "react-router-dom";
import { api } from "../api";
import { useApp } from "../ui";

const PERSONAS = [
  ["alice", "Alice Developer", "Requester"],
  ["bob", "Bob Approver", "Approver"],
  ["carol", "Carol SecOps", "Approver and admin"],
];

export default function Login() {
  const { mode, reloadMe, toast } = useApp();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const returnTo = pathname === "/" || pathname === "/login" ? "/new" : pathname;
  const devLogin = async (user) => {
    try {
      await api("auth/dev-login", { method: "POST", body: { user } });
      navigate(returnTo, { replace: true });
      await reloadMe();
    } catch (error) { toast(error.message, "bad"); }
  };
  return (
    <main className="login">
      <section className="login-box card">
        <div className="brand"><img src="./oracle-mark.svg" alt="" />OCI Credential Broker</div>
        <h1>Sign in</h1>
        {mode === "dev" ? (
          <div className="col">
            <p className="muted">Choose a test account.</p>
            {PERSONAS.map(([id, name, role]) => (
              <button key={id} type="button" className="persona" onClick={() => devLogin(id)}>
                <span><strong>{name}</strong><span className="small muted persona-role">{role}</span></span>
              </button>
            ))}
          </div>
        ) : (
          <>
            <p className="muted">Sign in to request and manage temporary access to Oracle Cloud.</p>
            <a className="btn primary lg" href={`auth/login?reauthenticate=true&return_to=${encodeURIComponent(returnTo)}`}>Sign in with OCI Identity</a>
          </>
        )}
      </section>
    </main>
  );
}
