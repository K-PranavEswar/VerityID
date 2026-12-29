import { useState } from "react";
import { Resource, Table } from "../../components/Data";
export default function Explorer() {
  const [kind, type] = useState("identity"),
    [q, search] = useState(""),
    [label, filter] = useState(""),
    [scenario, setScenario] = useState(""),
    [device, setDevice] = useState(""),
    [shared, setShared] = useState(false),
    [page, setPage] = useState(1);
  const personal = kind === "identity";
  function edit(set, value) {
    set(value);
    setPage(1);
  }
  const params = new URLSearchParams({
    page,
    page_size: 20,
    q,
    ...(label !== "" ? { label } : {}),
    ...(personal ? { scenario, device, shared_identity: shared } : {}),
  });
  return (
    <>
      <div className="filters">
        <select
          aria-label="Dataset"
          value={kind}
          onChange={(e) => edit(type, e.target.value)}
        >
          <option value="identity">Synthetic accounts</option>
          <option value="behavioral">Synthetic sessions</option>
        </select>
        <input
          aria-label="Search records"
          placeholder="Search generated records"
          value={q}
          onChange={(e) => edit(search, e.target.value)}
        />
        <select
          aria-label="Simulated class"
          value={label}
          onChange={(e) => edit(filter, e.target.value)}
        >
          <option value="">All simulated classes</option>
          <option value="0">{personal ? "Genuine" : "Normal"}</option>
          <option value="1">{personal ? "Fraudulent" : "Suspicious"}</option>
        </select>
        {personal && (
          <>
            <input
              aria-label="Device ID"
              placeholder="Exact device ID"
              value={device}
              onChange={(e) => edit(setDevice, e.target.value)}
            />
            <label>
              <input
                type="checkbox"
                checked={shared}
                onChange={(e) => edit(setShared, e.target.checked)}
              />{" "}
              Shared identity only
            </label>
          </>
        )}
      </div>
      <Resource path={"/datasets/" + kind + "?" + params}>
        {(data) => (
          <>
            {personal && (
              <label>
                Simulation scenario
                <select
                  value={scenario}
                  onChange={(e) => edit(setScenario, e.target.value)}
                >
                  <option value="">All scenarios</option>
                  {data.scenarios.map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
              </label>
            )}
            <Table
              rows={data.records.map((r) => ({
                id: r.session_id || r.user_id,
                ...r,
                simulation_class: personal
                  ? r.fraud_label
                    ? "Fraudulent"
                    : "Genuine"
                  : r.session_label
                    ? "Suspicious"
                    : "Normal",
              }))}
              columns={
                personal
                  ? [
                      "user_id",
                      "full_name",
                      "simulation_class",
                      "scenario",
                      "device_id",
                      "phone_id",
                      "identity_number",
                      "ip_address",
                      "associated_accounts",
                      "associated_devices",
                      "registered_at",
                      "email",
                      "date_of_birth",
                      "address",
                    ]
                  : [
                      "session_id",
                      "user_id",
                      "simulation_class",
                      "login_at",
                      "typing_speed",
                      "key_press_duration",
                      "mouse_speed",
                      "failed_attempts",
                    ]
              }
            />
            <div className="actions">
              <button
                className="smallbutton"
                disabled={page === 1}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </button>
              <small>
                Page {page} of {Math.max(1, Math.ceil(data.total / 20))} ·{" "}
                {data.total.toLocaleString()} records
              </small>
              <button
                className="smallbutton"
                disabled={page * 20 >= data.total}
                onClick={() => setPage(page + 1)}
              >
                Next
              </button>
            </div>
          </>
        )}
      </Resource>
    </>
  );
}
