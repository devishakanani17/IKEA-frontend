import React, { useEffect, useState } from "react";

const API = "/api";
function csrf() {
  const item = document.cookie.split("; ").find(x => x.startsWith("acms_csrf="));
  return item ? decodeURIComponent(item.split("=").slice(1).join("=")) : "";
}
async function request(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrf();
  const response = await fetch(API + path, { credentials: "include", ...options, headers });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.detail || "Request failed");
  return data;
}
const roleNames = {
  super_admin: "Super Admin", admin: "Admin",
  compliance_manager: "Compliance Manager", operator: "Operator", viewer: "Viewer"
};

export default function App() {
  const [user, setUser] = useState(null);
  const [page, setPage] = useState("login");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");
  const [dashboard, setDashboard] = useState(null);
  const [login, setLogin] = useState({ user_id: "", password: "" });
  const [forgot, setForgot] = useState({ user_id: "", email: "" });
  const [reset, setReset] = useState({ user_id: "", email: "", otp: "", new_password: "" });
  const [change, setChange] = useState({ current_password: "", new_password: "" });

  useEffect(() => {
    request("/auth/me").then(x => { setUser(x.user); setPage("home"); }).catch(() => {});
  }, []);

  useEffect(() => {
    if (user) request("/dashboard").then(setDashboard).catch(e => setError(e.message));
  }, [user]);

  async function run(fn) {
    setBusy(true); setError(""); setMessage("");
    try { await fn(); } catch (e) { setError(e.message); }
    finally { setBusy(false); }
  }
  async function signIn(e) {
    e.preventDefault();
    await run(async () => {
      const result = await request("/auth/login", { method: "POST", body: JSON.stringify(login) });
      setUser(result.user); setPage(result.user.force_password_change ? "change" : "home");
    });
  }
  async function signOut() {
    await run(async () => { await request("/auth/logout", { method: "POST" }); setUser(null); setDashboard(null); setPage("login"); });
  }
  async function sendOTP(e) {
    e.preventDefault();
    await run(async () => {
      const r = await request("/auth/forgot-password", { method: "POST", body: JSON.stringify(forgot) });
      setMessage(r.message); setReset(v => ({ ...v, user_id: forgot.user_id, email: forgot.email })); setPage("reset");
    });
  }
  async function resetPassword(e) {
    e.preventDefault();
    await run(async () => {
      const r = await request("/auth/reset-password-otp", { method: "POST", body: JSON.stringify(reset) });
      setMessage(r.message); setPage("login");
    });
  }
  async function changePassword(e) {
    e.preventDefault();
    await run(async () => {
      await request("/auth/change-password", { method: "POST", body: JSON.stringify(change) });
      const r = await request("/auth/me"); setUser(r.user); setPage("home"); setMessage("Password updated.");
    });
  }

  return <main className="shell">
    <section className="brand">
      <div className="brand-mark">S</div>
      <div><div className="brand-name">SHAILY</div><div className="brand-sub">ACMS · Compliance Management System</div></div>
    </section>
    <section className="panel">
      {error && <div className="alert error">{error}</div>}
      {message && <div className="alert success">{message}</div>}
      {page === "login" && <div className="auth">
        <div className="eyebrow">EMPLOYEE PORTAL</div><h1>Welcome back</h1>
        <p className="muted">Sign in to access Shaily's compliance workspace.</p>
        <form onSubmit={signIn}>
          <label>User ID</label><input autoComplete="username" placeholder="Enter your ACMS User ID" value={login.user_id} onChange={e => setLogin({...login,user_id:e.target.value})} required />
          <label>Password</label><input type="password" autoComplete="current-password" placeholder="Enter your password" value={login.password} onChange={e => setLogin({...login,password:e.target.value})} required />
          <button disabled={busy}>{busy ? "Signing in..." : "Sign In"}</button>
        </form>
        <button className="link" onClick={() => { setError(""); setMessage(""); setPage("forgot"); }}>Forgot Password?</button>
      </div>}
      {page === "forgot" && <div className="auth">
        <div className="eyebrow">ACCOUNT RECOVERY</div><h1>Reset password</h1><p className="muted">Enter your ACMS User ID and registered company email.</p>
        <form onSubmit={sendOTP}>
          <label>User ID</label><input value={forgot.user_id} onChange={e=>setForgot({...forgot,user_id:e.target.value})} required />
          <label>Company email</label><input type="email" value={forgot.email} onChange={e=>setForgot({...forgot,email:e.target.value})} required />
          <button disabled={busy}>{busy ? "Sending..." : "Send OTP"}</button>
        </form><button className="link" onClick={()=>setPage("login")}>Back to sign in</button>
      </div>}
      {page === "reset" && <div className="auth">
        <div className="eyebrow">VERIFY EMAIL</div><h1>Enter reset code</h1><p className="muted">Enter the six-digit code sent to your registered email.</p>
        <form onSubmit={resetPassword}>
          <label>Six-digit OTP</label><input inputMode="numeric" maxLength="6" value={reset.otp} onChange={e=>setReset({...reset,otp:e.target.value.replace(/\D/g,"")})} required />
          <label>New password (minimum 12 characters)</label><input type="password" minLength="12" value={reset.new_password} onChange={e=>setReset({...reset,new_password:e.target.value})} required />
          <button disabled={busy}>{busy ? "Resetting..." : "Reset Password"}</button>
        </form><button className="link" onClick={()=>setPage("login")}>Back to sign in</button>
      </div>}
      {page === "change" && <div className="auth">
        <div className="eyebrow">SECURITY</div><h1>Change temporary password</h1><p className="muted">Your administrator issued a temporary password. Choose a new password to continue.</p>
        <form onSubmit={changePassword}>
          <label>Current password</label><input type="password" value={change.current_password} onChange={e=>setChange({...change,current_password:e.target.value})} required />
          <label>New password (minimum 12 characters)</label><input type="password" minLength="12" value={change.new_password} onChange={e=>setChange({...change,new_password:e.target.value})} required />
          <button disabled={busy}>{busy ? "Updating..." : "Update Password"}</button>
        </form>
      </div>}
      {page === "home" && user && <div className="dashboard">
        <div className="eyebrow">SHAILY ACMS WORKSPACE</div><h1>Hello, {user.full_name}</h1>
        <p className="muted">Signed in as <b>{roleNames[user.role] || user.role}</b> · {user.user_id}</p>
        <div className="cards">{(dashboard?.cards || []).map((card,i)=><article className="card" key={card}><span className="card-no">0{i+1}</span><h3>{card}</h3><p>Available according to your assigned access.</p></article>)}</div>
        <button className="secondary" onClick={()=>setPage("change")}>Change Password</button>
        <button className="logout" onClick={signOut}>Sign Out</button>
      </div>}
    </section>
    <footer>Authorized Shaily personnel only · Access is monitored</footer>
  </main>;
}
