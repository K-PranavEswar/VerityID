import { useState, useRef, useEffect } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { Search, X, ChevronDown } from "lucide-react";
import { Resource, Table, Details } from "../components/Data";
import { api, problem } from "../services/api";
import { Findings } from "../components/Timeline";
import ActivityDashboard from "./ActivityDashboard";
export default function Management({ review }) {
  const [params] = useSearchParams();
  const [approved, setApproved] = useState(false);
  const [q, setQ] = useState(""),
    [account, setAccount] = useState(""),
    [status, setStatus] = useState(
      review
        ? "Pending"
        : params.get("verification") === "Verified"
          ? "Verified"
          : "",
    ),
    [selected, select] = useState(null),
    [reason, setReason] = useState(""),
    [message, msg] = useState(""),
    [busy, setBusy] = useState(false);
  const reviewPanel = useRef(null);
  const [expanded, setExpanded] = useState(false);
  useEffect(() => {
    if (selected) reviewPanel.current?.focus();
  }, [selected]);
  async function change(kind, status, reload) {
    if (status === "Rejected" && !reason.trim()) {
      msg("Provide a reason for rejection.");
      return;
    }
    if (!window.confirm("Set " + selected.full_name + " to " + status + "?"))
      return;
    setBusy(true);
    try {
      await api.put(
        "/admin/users/" + selected.id + "/" + kind,
        kind === "verification" ? { status, reason } : { status },
      );
      select(null);
      setApproved(kind === "verification" && status === "Verified");
      msg("Record updated.");
      reload();
    } catch (e) {
      msg(problem(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <>
      <div className="filters">
        <label>
          <Search size={16} />{" "}
          <input
            aria-label="Search users"
            placeholder="Search name, email or ID"
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
        </label>
        <select
          aria-label="Verification status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          {["", "Pending", "Verified", "Rejected"].map((s) => (
            <option key={s} value={s}>
              {s || "All verification statuses"}
            </option>
          ))}
        </select>
        <select
          aria-label="Account status"
          value={account}
          onChange={(e) => setAccount(e.target.value)}
        >
          {["", "Active", "Suspended"].map((s) => (
            <option key={s} value={s}>
              {s || "All accounts"}
            </option>
          ))}
        </select>
      </div>
      {message && <p role="status">{message}</p>}
      {approved && (
        <p>
          Identity approved. The holder can finish verification from their dashboard.{" "}
          <Link className="textlink" to="/workspace/blockchain">
            Manage credentials
          </Link>
          .
        </p>
      )}
      <Resource
        path={
          "/admin/users?" +
          new URLSearchParams({
            search: q,
            account_status: account,
            verification_status: status,
          })
        }
      >
        {(rows, reload) => (
          <>
            <Table
              rows={rows}
              columns={[
                "full_name",
                "email",
                "verification_status",
                "account_status",
              ]}
              action={(r) => (
                <button
                  className="smallbutton"
                  onClick={() => {
                    setExpanded(false);
                    select(r);
                    setReason("");
                    msg("");
                  }}
                >
                  Review
                </button>
              )}
            />
            {selected && (
              <section
                className="panel review-panel"
                ref={reviewPanel}
                tabIndex={-1}
              >
                <div className="row">
                  <h3>{selected.full_name}</h3>
                  <button
                    className="iconbtn"
                    aria-label="Close review"
                    onClick={() => select(null)}
                  >
                    <X size={17} />
                  </button>
                </div>
                <details
                  key={selected.id}
                  onToggle={(event) => setExpanded(event.currentTarget.open)}
                >
                  <summary className="button">
                    Activity and credential history
                  </summary>
                  {expanded && (
                    <ActivityDashboard key={selected.id} userId={selected.id} />
                  )}
                </details>
                <Resource path={"/admin/users/" + selected.id + "/identity"}>
                  {(data) => (
                    <Details
                      data={data}
                      keys={[
                        "id",
                        "email",
                        "phone",
                        "date_of_birth",
                        "address",
                        "demo_identity_number",
                        "verification_status",
                        "rejection_reason",
                        "account_status",
                      ]}
                    />
                  )}
                </Resource>
                <label>
                  Reason for rejection
                  <input
                    maxLength={500}
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                  />
                </label>
                <fieldset disabled={busy} className="actions">
                  <button
                    className="button primary"
                    onClick={() => change("verification", "Verified", reload)}
                  >
                    Approve identity
                  </button>
                  <button
                    className="button"
                    onClick={() => change("verification", "Rejected", reload)}
                  >
                    Reject identity
                  </button>
                  <button
                    className="button"
                    onClick={() =>
                      change(
                        "account",
                        selected.account_status === "Active"
                          ? "Suspended"
                          : "Active",
                        reload,
                      )
                    }
                  >
                    {selected.account_status === "Active"
                      ? "Suspend"
                      : "Reactivate"}{" "}
                    account
                  </button>
                </fieldset>
              </section>
            )}
          </>
        )}
      </Resource>
    </>
  );
}
export function Alerts() {
  const [message, msg] = useState(""),
    [busy, setBusy] = useState(false);
  return (
    <Resource path="/alerts">
      {(rows, reload) => (
        <>
          <details className="panel">
            <summary className="disclosure">
              Create manual alert
              <ChevronDown size={17} />
            </summary>
            <Resource path="/admin/users">
              {(users) =>
                users.length ? (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      const form = e.currentTarget;
                      setBusy(true);
                      try {
                        await api.post(
                          "/alerts",
                          Object.fromEntries(new FormData(form)),
                        );
                        form.reset();
                        reload();
                        msg("Alert created.");
                      } catch (err) {
                        msg(problem(err));
                      } finally {
                        setBusy(false);
                      }
                    }}
                  >
                    <div className="formgrid">
                      <label>
                        User
                        <select name="user_id">
                          {users.map((u) => (
                            <option key={u.id} value={u.id}>
                              {u.email}
                            </option>
                          ))}
                        </select>
                      </label>
                      <label>
                        Risk level
                        <select name="risk_level">
                          {["Low", "Medium", "High"].map((l) => (
                            <option key={l}>{l}</option>
                          ))}
                        </select>
                      </label>
                    </div>
                    <label>
                      Description
                      <textarea
                        name="description"
                        required
                        minLength={4}
                        maxLength={500}
                      />
                    </label>
                    <button className="button primary" disabled={busy}>
                      Create alert
                    </button>
                  </form>
                ) : (
                  <p>Register a user before creating an alert.</p>
                )
              }
            </Resource>
          </details>
          {message && <p role="status">{message}</p>}
          <section className="panel">
            <h3>Security findings</h3>
            <Findings rows={rows} />
          </section>
        </>
      )}
    </Resource>
  );
}
