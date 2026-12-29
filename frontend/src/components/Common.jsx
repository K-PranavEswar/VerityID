import {
  Sun,
  Moon,
  ArrowUpRight,
  Inbox,
  ChevronRight,
  AlertCircle,
} from "lucide-react";
import { Link, useLocation } from "react-router-dom";
import { useSession } from "../context/Session";

export function Mark() {
  return (
    <svg
      width="35"
      height="35"
      viewBox="0 0 36 36"
      fill="none"
      className="brandmark"
      aria-hidden="true"
    >
      <path d="M1 7h9.7L18 21.1 25.5 7H35L20.9 33h-5.8z" fill="currentColor" />
      <path d="m13.6 3.7 4.6 8.9L23 3.7z" fill="var(--accent)" />
      <path d="M25.5 7 18 21.1l4.6 8.8L35 7z" fill="var(--accent)" />
    </svg>
  );
}
export function Brand() {
  return (
    <Link className="brand" to="/" aria-label="VerityID home">
      <Mark />
      <span>VerityID</span>
    </Link>
  );
}
export function Theme() {
  const { dark, setDark } = useSession();
  const label = dark ? "Use light theme" : "Use dark theme";
  return (
    <button
      type="button"
      className="iconbtn theme-toggle"
      title={label}
      aria-label={label}
      onClick={() => setDark(!dark)}
    >
      {dark ? <Sun size={18} /> : <Moon size={18} />}
    </button>
  );
}
export function PublicHeader() {
  const { pathname } = useLocation(),
    { user } = useSession();
  const home = pathname === "/";
  return (
    <header className="top">
      <div className="wide topinner">
        <Brand />
        <nav aria-label="Public navigation">
          {home && (
            <a className="how" href="#features">
              How it works
            </a>
          )}
          {pathname === "/admin-login" ? (
            <Link to="/login">User login</Link>
          ) : (
            <Link to="/admin-login">
              Admin portal <ArrowUpRight size={15} />
            </Link>
          )}
          <i />
          <Theme />
          {home && (
            <Link
              className="smallbutton primary"
              to={user ? "/workspace" : "/login"}
            >
              {user ? "Dashboard" : "Sign in"}
            </Link>
          )}
        </nav>
      </div>
    </header>
  );
}
export function Footer() {
  const admin = useLocation().pathname === "/admin-login";
  return (
    <footer className="wide">
      <Brand />
      <Link to={admin ? "/login" : "/admin-login"}>
        {admin ? "User login" : "Admin portal"} <ArrowUpRight size={14} />
      </Link>
    </footer>
  );
}
export function Badge({ children }) {
  const k = String(children).toLowerCase();
  const kind = [
    "verified",
    "successful",
    "active",
    "valid",
    "low",
    "trusted",
    "allow",
    "allowed",
    "resolved",
    "confirmed",
    "delivered",
    "enabled",
    "completed",
  ].includes(k)
    ? "green"
    : [
          "suspended",
          "revoked",
          "rejected",
          "reject",
          "failed",
          "high",
          "blocked",
          "invalid",
          "invalid proof",
          "denied",
          "owner denied",
        ].includes(k)
      ? "red"
      : [
            "pending",
            "medium",
            "review",
            "open",
            "verification unavailable",
            "verify",
            "expired",
            "restricted",
            "challenge",
          ].includes(k)
        ? "amber"
        : "neutral";
  return (
    <span className={"badge " + kind}>
      <i />
      {children || "Unknown"}
    </span>
  );
}
export function Empty({ children, icon: Icon = Inbox }) {
  return (
    <div className="empty">
      <Icon size={22} />
      <span>{children}</span>
    </div>
  );
}
export function Loading({ children = "Loading records…" }) {
  return (
    <div className="loading" role="status">
      <span className="spinner" />
      {children}
    </div>
  );
}
export function Failure({ message, retry }) {
  return (
    <div className="error" role="alert">
      <AlertCircle size={17} />
      <span>{message}</span>
      {retry && (
        <button type="button" onClick={retry} className="textlink">
          Retry
        </button>
      )}
    </div>
  );
}
export function PanelTitle({ title, children, to, action = "View all" }) {
  return (
    <div className="panel-title">
      <h3>{title}</h3>
      {to ? (
        <Link className="subtlelink" to={to}>
          {action}
          <ChevronRight size={14} />
        </Link>
      ) : (
        children
      )}
    </div>
  );
}
