import { useState, useEffect, lazy, Suspense } from "react";
import { useSearchParams } from "react-router-dom";
import { api, problem } from "../../services/api";
import { Resource, Details } from "../../components/Data";
import Explorer from "./Explorer";
import "./lab.css";
const Graph = lazy(() => import("./Graph")),
  Profiles = lazy(() => import("./Profiles"));
const tabs = [
  "Dataset Overview",
  "Dataset Generator",
  "Dataset Explorer",
  "Identity Graph Explorer",
  "Behavioral Data Explorer",
  "Dataset Quality Report",
];
const types = [
  "identity",
  "behavioral",
  "identity_labels",
  "behavioral_labels",
  "identity_features",
  "behavioral_features",
  "nodes",
  "edges",
  "splits",
  ...["identity", "behavioral"].flatMap(kind =>
    ["train", "validation", "test"].map(part => kind + "_" + part)
  ),
];
function Counts({ data }) {
  return (
    <div className="statgrid">
      {Object.entries(data)
        .filter(([k]) => !["version", "generated_at"].includes(k))
        .map(([k, n]) => (
          <section className="stat" key={k}>
            <small>
              {{
                accounts: "Synthetic accounts",
                sessions: "Simulated sessions",
                nodes: "Graph nodes",
                edges: "Graph edges",
              }[k] || k}
            </small>
            <strong>{n.toLocaleString()}</strong>
          </section>
        ))}
    </div>
  );
}
function Generator({ status, run, busy }) {
  const [format, setFormat] = useState("identity");
  return (
    <>
      <form
        className="panel"
        onSubmit={(e) => {
          e.preventDefault();
          if (
            status.version &&
            !confirm(
              "Replace the current synthetic dataset with a newly generated version?",
            )
          )
            return;
          const params = Object.fromEntries(
            [...new FormData(e.target)].map(([k, v]) => [k, Number(v)]),
          );
          run("generate", { ...params, replace_version: status.version });
        }}
      >
        <div className="formgrid">
          {[
            ["accounts", "Synthetic accounts", 10000, 100, 50000],
            ["fraud_percent", "Fraudulent accounts (%)", 10, 0.1, 50],
            ["sessions", "Behavioral sessions", 20000, 100, 100000],
            ["suspicious_percent", "Suspicious sessions (%)", 10, 0.1, 25],
            ["seed", "Random seed", 42, 0, 4294967295],
          ].map(([name, title, value, min, max]) => (
            <label key={name}>
              {title}
              <input
                required
                type="number"
                name={name}
                min={min}
                max={max}
                step={name.endsWith("percent") ? 0.1 : 1}
                defaultValue={value}
              />
            </label>
          ))}
        </div>
        <button disabled={busy} className="button primary">
          Generate Dataset
        </button>
      </form>
      <div className="actions">
        {[
          ["validate", "Validate Dataset"],
          ["preprocess", "Prepare Features"],
          ["build-graph", "Build Identity Graph"],
        ].map(([k, v]) => (
          <button
            disabled={busy || !status.version}
            className="button"
            key={k}
            onClick={() => run(k)}
          >
            {v}
          </button>
        ))}
      </div>
      {status.version && (
        <section className="panel">
          <h3>Download generated files</h3>
          <div className="filters">
            <select
              aria-label="CSV file"
              value={format}
              onChange={(e) => setFormat(e.target.value)}
            >
              {types.map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
            <a
              className="button"
              download
              href={"/api/datasets/export/" + format}
            >
              Export CSV
            </a>
            <a className="button" download href="/api/datasets/export/summary">
              Download Dataset Summary
            </a>
          </div>
        </section>
      )}
    </>
  );
}
function Quality() {
  return (
    <Resource path="/datasets/quality-report">
      {(r) => (
        <>
          <section className="panel">
            <h3>{r.passed ? "Dataset checks passed" : "Review required"}</h3>
            <Details
              data={r}
              keys={[
                "generated_at",
                "missing_values",
                "invalid_records",
                "duplicate_records",
                "components",
                "largest_component",
              ]}
            />
          </section>
          <Counts data={r.class_distribution} />
          <h3>Dataset splits</h3>
          <div className="tablescroll">
            <table>
              <thead>
                <tr>
                  <th>Dataset</th>
                  <th>Training</th>
                  <th>Validation</th>
                  <th>Test</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(r.splits).map(([k, v]) => (
                  <tr key={k}>
                    <td>{k}</td>
                    <td>{v.train}</td>
                    <td>{v.validation}</td>
                    <td>{v.test}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <section className="panel">
            <h3>Integrity and leakage checks</h3>
            <dl className="details">
              {Object.entries(r.checks).map(([k, v]) => (
                <div key={k}>
                  <dt>{k.replaceAll("_", " ")}</dt>
                  <dd>{v ? "Passed" : "Failed"}</dd>
                </div>
              ))}
            </dl>
          </section>
        </>
      )}
    </Resource>
  );
}
export default function Lab() {
  const [params, setParams] = useSearchParams(),
    index = tabs.indexOf(params.get("view")),
    tab = index < 0 ? 0 : index;
  const [status, setStatus] = useState(null),
    [error, msg] = useState(""),
    [pending, setPending] = useState(false),
    [tick, refresh] = useState(0);
  useEffect(() => {
    let alive = true,
      timer;
    async function poll() {
      try {
        const { data } = await api.get("/datasets/status");
        if (alive) {
          setStatus(data);
          timer = setTimeout(poll, data.state === "running" ? 650 : 3500);
        }
      } catch (e) {
        if (alive) msg(problem(e));
      }
    }
    poll();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [tick]);
  async function run(action, data) {
    setPending(true);
    msg("");
    try {
      await api.post("/datasets/" + action, data);
      setStatus((s) => ({
        ...s,
        state: "running",
        stage: "Starting operation",
        progress: 0,
      }));
    } catch (e) {
      msg(problem(e));
    } finally {
      setPending(false);
      refresh((v) => v + 1);
    }
  }
  return (
    <div className="datalab">
      <div className="labtabs" aria-label="AI Data Lab pages">
        {tabs.map((s, i) => (
          <button
            key={s}
            aria-current={tab === i ? "page" : undefined}
            onClick={() => setParams({ view: s })}
          >
            {s}
          </button>
        ))}
      </div>
      <div className="row">
        <h3>{tabs[tab]}</h3>
        <small>Synthetic data</small>
      </div>
      {error && (
        <p role="alert" className="error">
          {error}{" "}
          <button
            onClick={() => {
              msg("");
              refresh((v) => v + 1);
            }}
          >
            Retry
          </button>
        </p>
      )}
      {!status ? (
        <p>Loading dataset status…</p>
      ) : (
        <>
          {(status.state === "running" ||
            status.state === "failed" ||
            tab === 1) && (
            <section
              role="status"
              className={status.state === "failed" ? "error" : "jobstate"}
            >
              {status.stage}
              {status.state === "running" && (
                <progress max="100" value={status.progress} />
              )}
            </section>
          )}
          {tab === 1 ? (
            <Generator
              status={status}
              run={run}
              busy={pending || status.state === "running"}
            />
          ) : !status.version ? (
            <div className="empty">
              Generate a dataset to open this page.
              <button
                className="smallbutton"
                onClick={() => setParams({ view: tabs[1] })}
              >
                Open generator
              </button>
            </div>
          ) : (
            <Suspense fallback={<p>Loading explorer…</p>}>
              <div key={status.version + ":" + status.state}>
                {
                  [
                    <Resource path="/datasets/summary">
                      {(r) => (
                        <>
                          <Counts data={r} />
                          <p>
                            Generated{" "}
                            {new Date(r.generated_at).toLocaleString()}
                          </p>
                        </>
                      )}
                    </Resource>,
                    null,
                    <Explorer />,
                    <Graph />,
                    <Profiles />,
                    <Quality />,
                  ][tab]
                }
              </div>
            </Suspense>
          )}
        </>
      )}
    </div>
  );
}
