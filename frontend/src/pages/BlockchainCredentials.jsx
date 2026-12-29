import { useEffect, useState, useRef } from "react";
import { Link } from "react-router-dom";
import { Resource, Table, Details } from "../components/Data";
import { api, problem } from "../services/api";
export default function BlockchainCredentials() {
  const [tab, setTab] = useState("Overview"),
    [tick, bump] = useState(0),
    [page, setPage] = useState(1),
    [search, setSearch] = useState(""),
    [status, setStatus] = useState(""),
    [selected, select] = useState(null),
    [message, msg] = useState(""),
    [busy, setBusy] = useState(false),
    [outcome, setOutcome] = useState(null);
  const pending = useRef(null);
  useEffect(() => {
    const t = setInterval(() => bump((v) => v + 1), 10000);
    return () => clearInterval(t);
  }, []);
  async function request(path, data) {
    setBusy(true);
    msg("");
    try {
      const r = await api.post(path, data);
      setOutcome(r.data);
      msg(
        r.data.transaction_status
          ? "Transaction " +
              r.data.transaction_status.toLowerCase() +
              ". Only confirmed on-chain changes take effect."
          : r.data.message || "Status checked.",
      );
      pending.current = null;
      bump((v) => v + 1);
      return r.data;
    } catch (e) {
      msg(problem(e));
      return null;
    } finally {
      setBusy(false);
    }
  }
  function payload(values) {
    const signature = JSON.stringify(values);
    if (pending.current?.signature !== signature)
      pending.current = { signature, id: crypto.randomUUID() };
    return { ...values, request_id: pending.current.id, confirmed: true };
  }
  return (
    <>
      <div className="actions">
        {["Overview", "Credential Management", "Blockchain Explorer"].map(
          (t) => (
            <button
              key={t}
              className={"button " + (t === tab ? "primary" : "")}
              onClick={() => {
                setTab(t);
                setPage(1);
              }}
            >
              {t}
            </button>
          ),
        )}
      </div>
      <p>
        Credential changes require MFA verified within ten minutes.{" "}
        <Link className="textlink" to="/workspace/security-center">
          Open Security Center
        </Link>
      </p>
      {message && <p role="status">{message}</p>}
      {outcome?.transaction_hash && (
        <section className="panel">
          <Details
            data={outcome}
            keys={[
              "transaction_hash",
              "transaction_type",
              "transaction_status",
              "block_number",
              "failure_reason",
            ]}
          />
        </section>
      )}
      {tab === "Overview" && (
        <Resource key={tick} path="/blockchain/status">
          {(s) => (
            <>
              <section className="panel">
                <h3>Local blockchain connection</h3>
                <Details
                  data={s}
                  keys={[
                    "connection_status",
                    "network",
                    "chain_id",
                    "latest_block",
                    "contract_address",
                    "required_confirmations",
                    "total_transactions",
                    "message",
                  ]}
                />
                <button
                  disabled={busy}
                  className="button"
                  onClick={() => request("/blockchain/sync", {})}
                >
                  Synchronize blockchain
                </button>
              </section>
              <section className="panel">
                <h3>Transactions</h3>
                <Details
                  data={s.transactions}
                  keys={Object.keys(s.transactions)}
                />
              </section>
              <section className="panel">
                <h3>Credential counts</h3>
                <p>
                  {s.counts_source}. Check an individual credential for its
                  current blockchain status.
                </p>
                <Details
                  data={s.credentials}
                  keys={Object.keys(s.credentials)}
                />
              </section>
            </>
          )}
        </Resource>
      )}
      {tab === "Credential Management" && (
        <>
          <section className="panel">
            <h3>Issue an approved identity credential</h3>
            <Resource path="/admin/users?verification_status=Verified&account_status=Active">
              {(users) => (
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const values = Object.fromEntries(new FormData(e.target));
                    values.valid_days = Number(values.valid_days);
                    if (
                      confirm(
                        "Issue this approved identity a credential on the local blockchain?",
                      )
                    )
                      await request("/credentials/issue", payload(values));
                  }}
                >
                  <label>
                    Approved identity
                    <select
                      name="user_id"
                      required
                      aria-label="Approved identity"
                    >
                      {users.map((u) => (
                        <option value={u.id} key={u.id}>
                          {u.full_name} · {u.id}
                        </option>
                      ))}
                    </select>
                  </label>
                  <label>
                    Validity in days
                    <input
                      type="number"
                      name="valid_days"
                      defaultValue={365}
                      min={1}
                      max={1825}
                      required
                    />
                  </label>
                  <label>
                    Issuance review reason
                    <textarea
                      name="reason"
                      minLength={8}
                      maxLength={1000}
                      required
                    />
                  </label>
                  <button
                    className="button primary"
                    disabled={busy || !users.length}
                  >
                    Issue credential
                  </button>
                </form>
              )}
            </Resource>
          </section>
          <div className="filters">
            <label>
              Search credential or user ID
              <input
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                maxLength={100}
              />
            </label>
            <label>
              Status
              <select
                value={status}
                onChange={(e) => {
                  setStatus(e.target.value);
                  setPage(1);
                }}
                aria-label="Credential status filter"
              >
                {[
                  "",
                  "Active",
                  "Suspended",
                  "Revoked",
                  "Expired",
                  "Not Issued",
                ].map((s) => (
                  <option key={s} value={s}>
                    {s || "All statuses"}
                  </option>
                ))}
              </select>
            </label>
          </div>
          <Resource
            key={tick}
            path={
              "/credentials?" + new URLSearchParams({ page, search, status })
            }
          >
            {(data) => (
              <>
                <Table
                  rows={data.records}
                  columns={[
                    "credential_reference",
                    "user_id",
                    "verification_status",
                    "credential_status",
                    "expires_at",
                  ]}
                  action={(r) => (
                    <button className="smallbutton" onClick={() => select(r)}>
                      Manage credential
                    </button>
                  )}
                />
                <Pager page={page} setPage={setPage} total={data.total} />
              </>
            )}
          </Resource>
          {selected && (
            <section className="panel">
              <h3>Credential investigation</h3>
              <Details
                data={selected}
                keys={[
                  "credential_reference",
                  "verification_status",
                  "issuer_address",
                  "issuance_transaction_hash",
                ]}
              />
              <button
                className="button"
                onClick={async () => {
                  const r = await request("/credentials/verify", {
                    credential_reference: selected.credential_reference,
                  });
                  if (r)
                    msg(
                      r.result +
                        " — status verification only; holder ownership is not verified.",
                    );
                }}
              >
                Verify credential
              </button>
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const values = Object.fromEntries(new FormData(e.target));
                  const action = values.action;
                  delete values.action;
                  if (
                    confirm(
                      action === "revoke"
                        ? "Permanently revoke this credential? This cannot be undone."
                        : "Confirm reviewed credential status change?",
                    )
                  ) {
                    const body = payload({ ...values, action });
                    delete body.action;
                    const r = await request(
                      "/credentials/" + selected.id + "/" + action,
                      body,
                    );
                    if (r) select(null);
                  }
                }}
              >
                <label>
                  Reviewed action
                  <select name="action" aria-label="Reviewed action">
                    <option value="suspend">Suspend</option>
                    <option value="reactivate">Reactivate after review</option>
                    <option value="revoke">Permanently revoke</option>
                  </select>
                </label>
                <label>
                  Investigation reason
                  <textarea
                    name="reason"
                    required
                    minLength={8}
                    maxLength={1000}
                  />
                </label>
                <button disabled={busy} className="button">
                  Submit reviewed change
                </button>
              </form>
              <Resource path={"/credentials/" + selected.id + "/history"}>
                {(rows) => <Table rows={rows} />}
              </Resource>
            </section>
          )}
        </>
      )}
      {tab === "Blockchain Explorer" && (
        <>
          <section className="panel">
            <h3>Registry transactions</h3>
            <Resource
              key={"tx" + tick}
              path={"/blockchain/transactions?page=" + page}
            >
              {(data) => (
                <>
                  <Table rows={data.records} />
                  <Pager page={page} setPage={setPage} total={data.total} />
                </>
              )}
            </Resource>
          </section>
          <section className="panel">
            <h3>Confirmed contract events</h3>
            <Resource
              key={"ev" + tick}
              path={"/blockchain/events?page=" + page}
            >
              {(data) => <Table rows={data.records} />}
            </Resource>
          </section>
        </>
      )}
    </>
  );
}
function Pager({ page, setPage, total }) {
  return (
    <div className="actions">
      <button
        className="smallbutton"
        disabled={page === 1}
        onClick={() => setPage(page - 1)}
      >
        Previous
      </button>
      <span>
        Page {page} · {total} records
      </span>
      <button
        className="smallbutton"
        disabled={page * 20 >= total}
        onClick={() => setPage(page + 1)}
      >
        Next
      </button>
    </div>
  );
}
