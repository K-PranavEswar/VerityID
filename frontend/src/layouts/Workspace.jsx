import { lazy, Suspense, useState, useEffect, useRef } from "react";
import {
  Link,
  Navigate,
  NavLink,
  useNavigate,
  useParams,
} from "react-router-dom";
import {
  PanelsTopLeft,
  ScanFace,
  Activity,
  Monitor,
  Contact,
  Settings as Gear,
  LogOut,
  Users,
  ShieldCheck,
  ChartNoAxesCombined,
  Bell,
  ClipboardList,
  Menu,
  PanelLeftOpen,
  PanelLeftClose,
  X,
  ChevronRight,
  Blocks,
  ShieldAlert,
  History,
  LayoutDashboard,
  IdCard,
  CalendarDays,
  FlaskConical,
} from "lucide-react";
import { Brand, Theme, Failure, Loading } from "../components/Common";
import { Table, Details, Resource } from "../components/Data";
import { useSession } from "../context/Session";
import { api, problem } from "../services/api";
import Overview from "../pages/Overview";
import Management, { Alerts } from "../pages/Management";
import Settings from "../pages/Settings";
import Sample from "../pages/Sample";
import { useSessionMonitoring } from "../hooks/useSessionMonitoring";
const ConnectedApplications = lazy(
  () => import("../pages/ConnectedApplications"),
);
const SecurityCenter = lazy(() => import("../pages/SecurityCenter"));
import ActivityDashboard from "../pages/ActivityDashboard";
import Connect from "../pages/Connect";
const PrivacyCenter = lazy(() => import("../pages/PrivacyCenter"));
const ZKManagement = lazy(() => import("../pages/ZKManagement"));
const IdentityStatus = lazy(() => import("../pages/IdentityStatus"));
const IdentityStatusManagement = lazy(
  () => import("../pages/IdentityStatusManagement"),
);
const BlockchainCredentials = lazy(
  () => import("../pages/BlockchainCredentials"),
);
const TakeoverDetection = lazy(() => import("../pages/TakeoverDetection"));
const Lab = lazy(() => import("../pages/lab/Lab"));
const FraudDetection = lazy(() => import("../pages/FraudDetection"));
const overview = ["overview", "Overview", PanelsTopLeft],
  settings = ["settings", "Settings", Gear],
  credentials = ["credentials", "Digital Credentials", Contact];
const identityStatus = ["identity-status", "Identity Status", ShieldCheck];
const personalRoutes = [
  overview,
  identityStatus,
  ["verify", "Verify identity", ShieldCheck],
  ["notifications", "Account Notifications", Bell],
  ["privacy-center", "Privacy Center", ShieldCheck],
  ["security-center", "Security Center", ShieldCheck],
  ["identity", "My Identity", ScanFace],
  ["activity", "Security Activity", Activity],
  ["devices", "Trusted Devices", Monitor],
  credentials,
  settings,
];
const adminRoutes = [
  ["connected-applications", "Connected Applications", ShieldCheck],
  overview,
  ["identity-status-management", "Identity Status Management", ShieldCheck],
  ["privacy-center", "Privacy Center", ShieldCheck],
  ["zk-management", "Zero-Knowledge Proofs", ShieldCheck],
  ["security-center", "Security Center", ShieldCheck],
  ["users", "User Management", Users],
  ["verification", "Identity Verification", ShieldCheck],
  ["investigations", "Identity investigations", ShieldCheck],
  ["session-reviews", "Session investigations", Monitor],
  ["activity", "Login Activity", Activity],
  ["devices", "Device Monitoring", Monitor],
  ["behavior", "Behavioral Data", ChartNoAxesCombined],
  ["alerts", "Fraud Alerts", Bell],
  credentials,
  ["audit", "Audit Logs", ClipboardList],
  ["data-lab", "AI Data Lab", FlaskConical],
  ["fraud-detection", "AI Fraud Detection", ShieldCheck],
  ["takeover-detection", "Account-Takeover Detection", Monitor],
  ["blockchain", "Blockchain and Credentials", ShieldCheck],
  settings,
];
const admins = [
  ["overview", "Dashboard", LayoutDashboard],
  ["users", "Users", Users],
  ["alerts", "Suspicious Activities", ShieldAlert],
  ["blockchain", "Credentials", IdCard],
  ["connected-applications", "Connected Applications", Blocks],
  settings,
];
// These pages all read the signed-in user's /activity/summary.
const dashboardPages = [
  ["overview", "Dashboard", LayoutDashboard],
  ["analytics", "Activity Analytics", ChartNoAxesCombined],
  ["history", "Activity History", History],
  ["credentials", "Digital Credential", IdCard],
  ["suspicious", "Suspicious Activities", ShieldAlert],
];
const personal = [
  ...dashboardPages,
  identityStatus,
  ["connected-applications", "Connected Applications", Blocks],
  settings,
];
const recoveryPages = [
  "identity-status",
  "verify",
  "privacy-center",
  "security-center",
  "notifications",
  "settings",
];
function Content({ page, admin }) {
  const [error, msg] = useState("");
  const { user } = useSession();
  if (
    [
      "data-lab",
      "fraud-detection",
      "takeover-detection",
      "zk-management",
    ].includes(page) &&
    !user.developer_tools
  )
    return <Navigate to="/workspace/settings" replace />;
  switch (page) {
    case "connected-applications":
      return (
        <Suspense fallback={<Loading />}>
          <ConnectedApplications personal={!admin} />
        </Suspense>
      );
    case "identity-status":
      return (
        <Suspense fallback={<Loading>Loading identity status...</Loading>}>
          <IdentityStatus />
        </Suspense>
      );
    case "identity-status-management":
      return admin ? (
        <Suspense
          fallback={<Loading>Loading identity access management...</Loading>}
        >
          <IdentityStatusManagement />
        </Suspense>
      ) : (
        <Navigate to="/workspace/identity-status" replace />
      );
    case "notifications":
      return (
        <Resource path="/notifications">
          {(rows) => <Table rows={rows} />}
        </Resource>
      );
    case "privacy-center":
      return (
        <Suspense fallback={<Loading>Loading privacy center...</Loading>}>
          <PrivacyCenter />
        </Suspense>
      );
    case "zk-management":
      return admin ? (
        <Suspense fallback={<Loading>Loading proof management...</Loading>}>
          <ZKManagement />
        </Suspense>
      ) : (
        <Navigate to="../overview" replace />
      );
    case "blockchain":
      return (
        <Suspense fallback={<Loading>Loading blockchain records...</Loading>}>
          <BlockchainCredentials />
        </Suspense>
      );
    case "security-center":
      return (
        <Suspense fallback={<Loading>Loading security center...</Loading>}>
          <SecurityCenter />
        </Suspense>
      );
    case "takeover-detection":
      return (
        <Suspense fallback={<Loading>Loading behavioral detection...</Loading>}>
          <TakeoverDetection />
        </Suspense>
      );
    case "fraud-detection":
      return (
        <Suspense fallback={<Loading>Loading fraud detection...</Loading>}>
          <FraudDetection />
        </Suspense>
      );
    case "data-lab":
      return (
        <Suspense fallback={<Loading>Loading AI Data Lab...</Loading>}>
          <Lab />
        </Suspense>
      );
    case "overview":
      if (admin) return <Overview />;
      return <ActivityDashboard page={page} />;
    case "analytics":
    case "history":
    case "suspicious":
      return <ActivityDashboard page={page} />;
    case "users":
    case "verification":
      return <Management key={page} review={page === "verification"} />;
    case "identity":
      return (
        <Resource path="/identity">
          {(u) => (
            <section className="panel">
              <Details
                data={u}
                keys={[
                  "id",
                  "full_name",
                  "email",
                  "phone",
                  "date_of_birth",
                  "address",
                  "demo_identity_number",
                  "verification_status",
                  "verified_at",
                ]}
              />
            </section>
          )}
        </Resource>
      );
    case "devices":
      return (
        <>
          <p>
            Device information is an unverified security signal. Trust is a
            preference for your account.
          </p>
          {error && <p role="alert">{error}</p>}
          <Resource path="/devices">
            {(rows, reload) => (
              <Table
                rows={rows}
                columns={[
                  ...(admin ? ["user_id"] : []),
                  "browser",
                  "operating_system",
                  "device_identifier",
                  "ip_address",
                  "last_seen",
                  "is_trusted",
                ]}
                action={
                  !admin
                    ? (r) => (
                        <button
                          className="smallbutton"
                          onClick={async () => {
                            if (
                              r.is_trusted &&
                              !window.confirm(
                                "Remove this device from your trusted list?",
                              )
                            )
                              return;
                            try {
                              await api.put("/devices/" + r.id + "/trust", {
                                enabled: !r.is_trusted,
                              });
                              reload();
                            } catch (e) {
                              msg(problem(e));
                            }
                          }}
                        >
                          {r.is_trusted ? "Remove trust" : "Trust device"}
                        </button>
                      )
                    : null
                }
              />
            )}
          </Resource>
        </>
      );
    case "settings":
      return <Settings />;
    case "alerts":
      return (
        <>
          <div className="actions section-links">
            <Link className="button" to="/workspace/investigations">
              Identity predictions <ChevronRight size={14} />
            </Link>
            <Link className="button" to="/workspace/session-reviews">
              Session predictions <ChevronRight size={14} />
            </Link>
            <Link className="button" to="/workspace/activity">
              Login history <ChevronRight size={14} />
            </Link>
          </div>
          <Alerts />
        </>
      );
    case "session-reviews":
      return (
        <Suspense fallback={<Loading>Loading session reviews...</Loading>}>
          <TakeoverDetection reviewsOnly />
        </Suspense>
      );
    case "investigations":
      return (
        <Suspense fallback={<Loading>Loading identity reviews...</Loading>}>
          <FraudDetection reviewsOnly />
        </Suspense>
      );
    case "sample":
      return <Sample />;
    case "credentials":
      return admin ? (
        <Navigate to="/workspace/blockchain" replace />
      ) : (
        <ActivityDashboard page={page} />
      );
    default:
      return (
        <Resource
          path={
            {
              activity: "/login-history",
              behavior: "/behavior",
              audit: "/audit-logs",
            }[page]
          }
        >
          {(rows) => <Table rows={rows} />}
        </Resource>
      );
  }
}
export default function Workspace() {
  const { page = "overview" } = useParams(),
    { user, setUser, ready, error, refresh } = useSession(),
    [collapsed, collapse] = useState(
      () => localStorage.getItem("verity-sidebar") === "compact",
    ),
    [open, menu] = useState(false),
    [message, msg] = useState(""),
    [monitoring, setMonitoring] = useState(false),
    nav = useNavigate();
  const identityAllowed =
    user?.verification_status === "Verified" && user.session_identity_allowed;
  useSessionMonitoring(user, monitoring && identityAllowed, msg);
  const trigger = useRef(null),
    drawer = useRef(null);
  useEffect(() => {
    menu(false);
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [page]);
  useEffect(() => {
    if (!open) return;
    const button = trigger.current;
    drawer.current?.querySelector("button.mobile")?.focus();
    const close = (e) => {
      if (e.key === "Escape" || innerWidth > 800) menu(false);
    };
    window.addEventListener("keydown", close);
    window.addEventListener("resize", close);
    return () => {
      window.removeEventListener("keydown", close);
      window.removeEventListener("resize", close);
      button?.focus();
    };
  }, [open]);
  if (!ready) return <Loading>Loading workspace…</Loading>;
  if (error)
    return (
      <main>
        <Failure message={error} retry={refresh} />
      </main>
    );
  if (!user) return <Navigate replace to="/login" />;
  if (
    !["Admin", "User"].includes(user.role) ||
    (user.role === "Admin" && user.verification_status !== "Verified")
  )
    return <Failure message="This account cannot open a workspace." />;
  const admin = user.role === "Admin",
    restricted = user.session_status === "Restricted",
    items = admin
      ? admins
      : restricted
        ? personalRoutes.filter(([id]) =>
            ["identity-status", "notifications", "security-center", "settings"]
              .includes(id),
          )
        : personal.filter(
            ([id]) => identityAllowed || id !== "connected-applications",
          ),
    active = [
      ...(admin
        ? [...admins, ...adminRoutes]
        : [...personal, ...personalRoutes]),
      ...(!admin ? [["sample", "Interaction Test", FlaskConical]] : []),
    ].find((x) => x[0] === page);
  if (!active) return <Navigate replace to="/workspace" />;
  if (!admin && restricted && !items.some(([id]) => id === page))
    return <Navigate replace to="/workspace/security-center" />;
  if (
    !admin &&
    !identityAllowed &&
    !dashboardPages.some(([id]) => id === page) &&
    !recoveryPages.includes(page)
  )
    return <Navigate replace to="/workspace/identity-status" />;
  if (page === "verify" && user.verification_status !== "Verified")
    return <Navigate replace to="/workspace/identity-status" />;
  if (page === "verify")
    return (
      <Connect
        key={user.id}
        personal
        onComplete={async () => {
          await refresh();
          nav("/workspace", { replace: true });
        }}
      />
    );
  async function logout() {
    if (!window.confirm("Sign out of this session?")) return;
    try {
      await api.post("/auth/logout");
      setUser(null);
      nav("/");
    } catch (e) {
      msg(problem(e));
    }
  }
  const initials = user.full_name
    .split(/\s+/)
    .slice(0, 2)
    .map((part) => part[0])
    .join("")
    .toUpperCase();
  return (
    <div
      className={
        "workspace " + (collapsed ? "compact " : "") + (open ? "menuopen" : "")
      }
    >
      {open && (
        <button
          className="shade"
          tabIndex={-1}
          onClick={() => menu(false)}
          aria-label="Dismiss navigation"
        />
      )}
      <aside id="navigation" ref={drawer} aria-label="Workspace navigation">
        <div className="sidebar-top">
          <Brand />
          <button
            className="mobile iconbtn"
            aria-label="Close navigation"
            onClick={() => menu(false)}
          >
            <X size={19} />
          </button>
        </div>
        <div className="navlabel">
          {admin ? "Administration" : "My workspace"}
        </div>
        <nav>
          {items.map(([id, title, Icon]) => (
            <NavLink
              key={id}
              end
              aria-label={title}
              title={title}
              onClick={() => menu(false)}
              className={page === id ? "selected" : ""}
              to={id === "overview" ? "/workspace" : "/workspace/" + id}
            >
              <Icon size={18} />
              <span>{title}</span>
            </NavLink>
          ))}
        </nav>
        <div className="account">
          <div className="user-summary">
            <span className="avatar">{initials}</span>
            <div>
              <strong>{user.full_name}</strong>
              <small>{admin ? "Administrator" : user.email}</small>
            </div>
          </div>
          <button
            className="logout"
            title="Logout"
            aria-label="Logout"
            onClick={logout}
          >
            <LogOut size={17} />
            <span>Logout</span>
          </button>
        </div>
      </aside>
      <div className="workmain" inert={open}>
        <header>
          <button
            className="iconbtn desktop"
            aria-expanded={!collapsed}
            aria-controls="navigation"
            aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            onClick={() => {
              localStorage.setItem(
                "verity-sidebar",
                collapsed ? "wide" : "compact",
              );
              collapse(!collapsed);
            }}
          >
            {collapsed ? (
              <PanelLeftOpen size={18} />
            ) : (
              <PanelLeftClose size={18} />
            )}
          </button>
          <button
            ref={trigger}
            className="iconbtn mobile"
            aria-label="Toggle navigation"
            aria-controls="navigation"
            aria-expanded={open}
            onClick={() => menu(!open)}
          >
            <Menu size={20} />
          </button>
          <div className="crumbs">
            <Link to="/workspace">
              {admin ? "Administration" : "Workspace"}
            </Link>
            <ChevronRight size={14} />
            <span>{active[1]}</span>
          </div>
          <Theme />
          <Link
            className="iconbtn"
            aria-label={admin ? "Review alerts" : "Account notifications"}
            title={admin ? "Review alerts" : "Account notifications"}
            to={admin ? "/workspace/alerts" : "/workspace/notifications"}
          >
            <Bell size={18} />
          </Link>
        </header>
        <main>
          <div className="page-title">
            <h2>{active[1]}</h2>
            {page === "overview" && (
              <span className="today">
                <CalendarDays size={15} />
                {new Date().toLocaleDateString(undefined, {
                  weekday: "short",
                  month: "short",
                  day: "numeric",
                  year: "numeric",
                })}
              </span>
            )}
          </div>
          {!admin && user.behavioral_consent && identityAllowed && (
            <label className="monitor">
              <input
                type="checkbox"
                checked={monitoring}
                onChange={(e) => setMonitoring(e.target.checked)}
              />
              Assess practice typing and pointer summaries every 90 seconds this
              session
            </label>
          )}
          {message && <p role="alert">{message}</p>}
          <Content key={user.id + ":" + page} page={page} admin={admin} />
        </main>
      </div>
    </div>
  );
}
