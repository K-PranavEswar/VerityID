import { Link } from "react-router-dom";
import { lazy, Suspense, useState } from "react";
import {
  ArrowUpRight,
  ShieldCheck,
  KeyRound,
  ScanFace,
  Blocks,
  RefreshCw,
  ShieldAlert,
  ChevronDown,
  IdCard,
  Copy,
} from "lucide-react";
import { Resource, Table, Details } from "../components/Data";
import { Timeline, Findings } from "../components/Timeline";
import { Print } from "../components/Fingerprint";
import { Badge, PanelTitle, Empty, Mark, Loading } from "../components/Common";
import { dateText } from "../utils/format";
import { useSession } from "../context/Session";
const Chart = lazy(() =>
  import("../components/VerificationChart").then((m) => ({
    default: m.SignInChart,
  })),
);

function Records({ title, rows, columns, empty }) {
  return (
    <section className="panel">
      <PanelTitle title={title} />
      <Table rows={rows} columns={columns} empty={empty} />
    </section>
  );
}
function IdentityCard({ row, link = false }) {
  if (!row)
    return (
      <section className="panel">
        <Empty icon={IdCard}>No credential has been issued.</Empty>
      </section>
    );
  const reference = row.credential_reference;
  return (
    <section className="identity-card">
      <Print />
      <div className="card-top">
        <span className="brand">
          <Mark />
          <span>VerityID</span>
        </span>
        <Badge>{row.verification_status}</Badge>
      </div>
      <div className="card-holder">
        <small>Credential holder</small>
        <h3>{row.holder}</h3>
        <span className="card-number" title={reference}>
          {reference ? reference.slice(0, 10) + "…" + reference.slice(-8) : "—"}
        </span>
      </div>
      <div className="card-end">
        <div>
          <small>Expires</small>
          {dateText(row.expires_at, "date")}
        </div>
        {link ? (
          <Link to="/workspace/credentials">
            View credential <ArrowUpRight size={15} />
          </Link>
        ) : (
          <div>
            <small>Issued</small>
            {dateText(row.issued_at, "date")}
          </div>
        )}
      </div>
    </section>
  );
}
function Credential({ row }) {
  const [notice, setNotice] = useState("");
  async function copyReference() {
    try {
      await navigator.clipboard.writeText(row.credential_reference);
      setNotice("Credential reference copied.");
    } catch {
      setNotice(
        "Copy is unavailable. Select the credential ID below to copy it manually.",
      );
    }
  }
  return (
    <section className="credential-record">
      <div className="dashboard-grid">
        <IdentityCard row={row} />
        <section className="panel">
          <PanelTitle title="Verification details" />
          {row.verification_status === "Verification Unavailable" && (
            <p>
              The registry could not confirm this credential. The saved status
              and past proofs are historical records.
            </p>
          )}
          <Details
            data={row}
            keys={[
              "credential_status",
              "current_blockchain_status",
              "zkp_result",
              "zkp_checked_at",
              "issued_at",
              "expires_at",
            ]}
          />
        </section>
      </div>
      <section className="panel ledger">
        <PanelTitle title="Blockchain record">
          {row.credential_reference && (
            <button
              type="button"
              className="smallbutton"
              onClick={copyReference}
            >
              <Copy size={14} /> Copy reference
            </button>
          )}
        </PanelTitle>
        {notice && <p role="status">{notice}</p>}
        <Details
          data={row}
          keys={[
            "credential_reference",
            "issuer_address",
            "issuance_transaction_hash",
            "contract_address",
            "blockchain_network",
            "last_synced_at",
            ...(row.revoked_at ? ["revoked_at"] : []),
          ]}
        />
        <details>
          <summary className="button">
            View credential transactions <ChevronDown size={15} />
          </summary>
          {row.transactions.length ? (
            row.transactions.map((tx) => (
              <Details
                key={tx.id}
                data={tx}
                keys={[
                  "transaction_type",
                  "transaction_status",
                  "transaction_hash",
                  "confirmed_at",
                  "block_number",
                  "block_hash",
                ]}
              />
            ))
          ) : (
            <Empty>No transactions recorded.</Empty>
          )}
        </details>
      </section>
    </section>
  );
}
function SessionVerification({ data }) {
  const { user } = useSession();
  const approved = data.verification_status === "Verified";
  return (
    <section className="panel row">
      <div>
        <div className="actions">
          <h3>Identity check for this session</h3>
          <Badge>{user.account_access_status}</Badge>
        </div>
        {!approved ? (
          <p>Waiting for identity approval before credential setup.</p>
        ) : user.administrator_review_required ? (
          <p>An administrator must review your verification before granting access.</p>
        ) : !user.session_identity_allowed ? (
          <p>Verify your credential to use connected applications.</p>
        ) : (
          <p>Verified for this session until {dateText(user.session_valid_until)}.</p>
        )}
      </div>
      <div className="actions">
        <Link className="button" to="/workspace/identity-status">
          View status
        </Link>
        {approved && (
          <Link className="button primary" to="/workspace/verify">
            {data.credentials.length ? "Re-verify identity" : "Set up credential"}
          </Link>
        )}
      </div>
    </section>
  );
}
function Summary({ data: d, full }) {
  const current = d.credentials[0];
  const list = [
    [ScanFace, "Identity approval", d.verification_status],
    [KeyRound, "Account", d.account_status],
    [ShieldCheck, "Last recorded proof", current?.zkp_result || "Not checked"],
    [Blocks, "Connected applications", d.connected.length],
    [
      ShieldAlert,
      "Open alerts",
      d.alerts.filter((a) => a.status === "Open").length,
    ],
  ];
  return (
    <>
      <div className="dashboard-grid">
        <IdentityCard row={current} link={!full} />
        <section className="panel status-panel">
          <PanelTitle
            title="Account security"
            to={full ? null : "/workspace/settings"}
            action="Settings"
          />
          {list.map(([Icon, name, value]) => (
            <div className="security-line" key={name}>
              <Icon size={17} />
              <span>{name}</span>
              {typeof value === "number" ? (
                <strong>{value}</strong>
              ) : (
                <Badge>{value}</Badge>
              )}
            </div>
          ))}
        </section>
      </div>
      {!full && (
        <div className="dashboard-grid">
          <Suspense fallback={<Loading />}>
            <Chart limited rows={d.signins} />
          </Suspense>
          <section className="panel">
            <PanelTitle title="Recent sign-ins" to="/workspace/history" />
            <Timeline rows={d.signins.slice(0, 4)} compact />
          </section>
        </div>
      )}
    </>
  );
}
export default function ActivityDashboard({ page, userId }) {
  const { refresh } = useSession();
  const full = Boolean(userId),
    overview = full || page === "overview",
    analytics = full || page === "analytics";
  return (
    <Resource
      path={
        "/activity/summary" +
        (full ? "?user_id=" + encodeURIComponent(userId) : "")
      }
    >
      {(d, reload) => (
        <div className={full ? "user-inspection" : "holder-view"}>
          {!full && (overview || page === "credentials") && (
            <SessionVerification data={d} />
          )}
          {overview && <Summary data={d} full={full} />}
          {(overview || page === "suspicious") && (
            <section className="panel">
              <PanelTitle
                title={overview ? "Suspicious activities" : "Security findings"}
                to={!full && overview ? "/workspace/suspicious" : null}
              />
              <Findings
                rows={full || !overview ? d.alerts : d.alerts.slice(0, 3)}
              />
            </section>
          )}
          {analytics && (
            <>
              <Suspense fallback={<Loading />}>
                <Chart limited rows={d.signins} />
              </Suspense>
              <Records
                title="Sessions"
                rows={d.signins}
                columns={[
                  "timestamp",
                  "device",
                  "browser",
                  "operating_system",
                  "ip_address",
                  "result",
                  "session_seconds",
                ]}
              />
              <Records
                title="Identity and behavioral analysis"
                rows={d.models}
                columns={[
                  "predicted_at",
                  "model",
                  "prediction_status",
                  "risk_level",
                  "risk_score",
                  "model_version",
                ]}
              />
              <Records
                title="Behavioral measurements"
                rows={d.samples}
                empty="No consented measurements have been recorded."
              />
              <Records
                title="Posting and interactions"
                rows={d.history.filter((r) => r.activity.endsWith(" check"))}
                columns={[
                  "timestamp",
                  "application",
                  "activity",
                  "risk_level",
                  "result",
                ]}
                empty="No connected application activity recorded."
              />
            </>
          )}
          {(full || page === "history") && (
            <section className="panel">
              <PanelTitle title="Activity by date" />
              <Timeline rows={d.history} />
            </section>
          )}
          {(full || page === "credentials") &&
            (d.credentials.length ? (
              d.credentials.map((c) => <Credential key={c.id} row={c} />)
            ) : (
              <Empty icon={IdCard}>No credential has been issued.</Empty>
            ))}
          <button
            type="button"
            className="smallbutton refresh"
            onClick={() => {
              if (!full) refresh();
              reload();
            }}
          >
            <RefreshCw size={14} />
            Refresh
          </button>
        </div>
      )}
    </Resource>
  );
}
