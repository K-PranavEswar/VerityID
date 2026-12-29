import { Link } from "react-router-dom";
import { lazy, Suspense } from "react";
import {
  Users,
  ShieldCheck,
  Clock3,
  Monitor,
  ArrowUpRight,
} from "lucide-react";
import { Resource } from "../components/Data";
import { PanelTitle, Loading } from "../components/Common";
import { Timeline } from "../components/Timeline";
const Verification = lazy(() => import("../components/VerificationChart"));
const SignIns = lazy(() =>
  import("../components/VerificationChart").then((m) => ({
    default: m.SignInChart,
  })),
);
const stats = [
  ["Registered users", Users, "users"],
  ["Verified", ShieldCheck, "users?verification=Verified"],
  ["Pending", Clock3, "verification"],
  ["Registered devices", Monitor, "devices"],
];
export default function Overview() {
  return (
    <Resource path="/admin/stats">
      {(data) => (
        <>
          <section className="panel metrics">
            {stats.map(([label, Icon, path]) => (
              <Link key={label} to={"/workspace/" + path}>
                <span>
                  <Icon size={16} />
                  {label}
                  <ArrowUpRight size={14} />
                </span>
                <strong>{data[label]}</strong>
              </Link>
            ))}
          </section>
          <Resource path="/login-history">
            {(rows) => (
              <>
                <div className="dashboard-grid">
                  <Suspense fallback={<Loading />}>
                    <SignIns rows={rows} />
                    <Verification stats={data} />
                  </Suspense>
                </div>
                <section className="panel">
                  <PanelTitle
                    title="Recent login activity"
                    to="/workspace/activity"
                  />
                  <Timeline compact rows={rows.slice(0, 5)} />
                </section>
              </>
            )}
          </Resource>
          <section className="panel">
            <PanelTitle
              title="Account totals"
              to="/workspace/users"
              action="Manage users"
            />
            <div className="account-totals">
              {[
                "Suspended",
                "Rejected",
                "Successful logins",
                "Failed logins",
              ].map((k) => (
                <div key={k}>
                  <small>{k}</small>
                  <strong>{data[k]}</strong>
                </div>
              ))}
            </div>
          </section>
        </>
      )}
    </Resource>
  );
}
