import { useEffect, useState } from "react";
import { api, problem } from "../services/api";
import { Resource, Table, Details } from "../components/Data";
export default function TakeoverDetection({reviewsOnly=false}) {
  const [tab, setTab] = useState(reviewsOnly?"Behavioral Analysis":"Overview"),
    [version, setVersion] = useState(""),
    [refresh, bump] = useState(0),
    [message, msg] = useState(""),
    [busy, setBusy] = useState(false),
    [selected, select] = useState(null),
    [page, setPage] = useState(1),
    [model, setModel] = useState(null),
    [result, setResult] = useState(null);
  useEffect(() => {
    if(reviewsOnly)return;
    let alive = true,
      timer;
    async function poll() {
      try {
        const { data } = await api.get("/behavior/model/status");
        if (alive) {
          setModel(data);
          timer = setTimeout(
            poll,
            data.training.state === "running" ? 1000 : 5000,
          );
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
  }, [refresh,reviewsOnly]);
  async function action(url, body, method = "post") {
    setBusy(true);
    msg("");
    try {
      const r = await api.request({
        url: "/behavior/" + url,
        method,
        data: body,
      });
      bump((v) => v + 1);
      return r.data;
    } catch (e) {
      msg(problem(e));
    } finally {
      setBusy(false);
    }
  }
  const tabs = reviewsOnly?[]:[
    "Overview",
    "Model Management",
    "Behavioral Analysis",
    "Simulation",
  ];
  return (
    <>
      <div className="actions">
        {tabs.map((t) => (
          <button
            className={"button " + (tab === t ? "primary" : "")}
            key={t}
            onClick={() => setTab(t)}
          >
            {t}
          </button>
        ))}
      </div>
      {message && <p className="error">{message}</p>}
      <p>
        Isolation Forest assesses session behavior using a personal baseline.
        Its measured performance comes from synthetic data.
      </p>
      {tab === "Overview" && (
        <Resource key={refresh} path="/behavior/admin-overview">
          {(r) => (
            <>
              <div className="statgrid">
                {Object.entries(r).map(([k, v]) => (
                  <section className="stat" key={k}>
                    <small>{k.replaceAll("_", " ")}</small>
                    <strong>{v}</strong>
                  </section>
                ))}
              </div>
              <form
                className="panel"
                onSubmit={(e) => {
                  e.preventDefault();
                  action(
                    "policy",
                    {
                      min_samples: Number(
                        new FormData(e.target).get("min_samples"),
                      ),
                    },
                    "put",
                  );
                }}
              >
                <label>
                  Minimum enrollment samples
                  <input
                    type="number"
                    name="min_samples"
                    defaultValue={r.minimum_samples}
                    min={3}
                    max={20}
                    required
                  />
                </label>
                <button className="button" disabled={busy}>
                  Save enrollment policy
                </button>
              </form>
            </>
          )}
        </Resource>
      )}
      {tab === "Model Management" && (
        <>
          <section className="panel">
            <h3>Isolation Forest training</h3>
            <p role="status">
              {model?.training.stage || model?.training.state || "Loading…"}
            </p>
            {model?.training.progress !== undefined && (
              <progress max={100} value={model.training.progress} />
            )}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                const form = Object.fromEntries(new FormData(e.target));
                const body = {};
                for (const [k, v] of Object.entries(form))
                  body[k] = v === "auto" ? "auto" : Number(v);
                if (
                  confirm(
                    "Train Isolation Forest using the existing synthetic behavioral dataset?",
                  )
                )
                  action("model/train", body);
              }}
            >
              <div className="formgrid">
                {[
                  ["n_estimators", 200],
                  ["max_samples", "auto"],
                  ["contamination", "auto"],
                  ["random_state", 42],
                  ["n_jobs", -1],
                  ["min_samples", 3],
                  ["high_fpr", 0.02],
                  ["medium_fpr", 0.1],
                ].map(([k, v]) => (
                  <label key={k}>
                    {k.replaceAll("_", " ")}
                    <input name={k} defaultValue={v} required />
                  </label>
                ))}
              </div>
              <button
                disabled={busy || model?.training.state === "running"}
                className="button primary"
              >
                Train Model
              </button>
            </form>
          </section>
          <Table
            rows={(model?.models || []).map((r) => ({
              ...r,
              id: r.model_version,
              active: r.model_version === model.active_version,
            }))}
            columns={[
              "model_version",
              "dataset_version",
              "trained_at",
              "training_rows",
              "active",
            ]}
            action={(r) => (
              <div className="actions">
                <button
                  className="smallbutton"
                  onClick={() => setVersion(r.model_version)}
                >
                  Evaluation
                </button>
                <button
                  className="smallbutton"
                  disabled={busy || r.active}
                  onClick={() => {
                    if (
                      confirm(
                        "Activate this behavioral model for login and session assessment?",
                      )
                    )
                      action("model/activate", { version: r.model_version });
                  }}
                >
                  Activate
                </button>
              </div>
            )}
          />
          {version && (
            <Resource path={"/behavior/model/metrics?version=" + version}>
              {(r) => (
                <section className="panel">
                  <h3>Held-out synthetic evaluation</h3>
                  <Table
                    rows={["isolation_forest", "rule_baseline"].map((k) => ({
                      id: k,
                      model: k,
                      ...r.metrics[k],
                    }))}
                    columns={[
                      "model",
                      "accuracy",
                      "precision",
                      "recall",
                      "f1_score",
                      "roc_auc",
                      "pr_auc",
                      "false_positive_rate",
                      "false_negative_rate",
                      "accounts",
                    ]}
                  />
                  <Table
                    rows={Object.entries(r.metrics.coverage).map(
                      ([part, value]) => ({ id: part, split: part, ...value }),
                    )}
                  />
                  <p>
                    Medium risk starts at {r.thresholds.medium.toFixed(2)}, high
                    risk at {r.thresholds.high.toFixed(2)}.
                  </p>
                  <div className="formgrid">
                    {[
                      "confusion_matrix",
                      "roc_curve",
                      "precision_recall_curve",
                      "anomaly_distribution",
                    ].map((name) => (
                      <img
                        alt={name.replaceAll("_", " ")}
                        key={name}
                        src={
                          "/api/behavior/model/plot/" +
                          name +
                          "?version=" +
                          version
                        }
                        style={{ width: "100%" }}
                      />
                    ))}
                  </div>
                </section>
              )}
            </Resource>
          )}
        </>
      )}
      {tab === "Behavioral Analysis" && (
        <>
          <Resource key={refresh} path={"/behavior/predictions?page=" + page}>
            {(r) => (
              <>
                <Table
                  rows={r.records}
                  columns={[
                    "user_id",
                    "session_id",
                    "prediction_status",
                    "risk_score",
                    "risk_level",
                    "recommended_action",
                    "created_at",
                    "review_status",
                  ]}
                  action={(r) => (
                    <button className="smallbutton" onClick={() => select(r)}>
                      Investigate
                    </button>
                  )}
                />
                <div className="actions">
                  <button
                    className="smallbutton"
                    disabled={page === 1}
                    onClick={() => setPage(page - 1)}
                  >
                    Previous
                  </button>
                  <span>
                    Page {page} · {r.total} assessments
                  </span>
                  <button
                    className="smallbutton"
                    disabled={page * 20 >= r.total}
                    onClick={() => setPage(page + 1)}
                  >
                    Next
                  </button>
                </div>
              </>
            )}
          </Resource>
          {selected && (
            <section className="panel">
              <h3>Session investigation</h3>
              <Details
                data={selected}
                keys={[
                  "user_id",
                  "session_id",
                  "model_version",
                  "prediction_status",
                  "risk_level",
                  "recommended_action",
                  "created_at",
                ]}
              />
              {["baseline", "measurements", "deviations", "context"].map(
                (k) =>
                  selected.observed_indicators[k] && (
                    <div key={k}>
                      <h3>{k}</h3>
                      <Details
                        data={selected.observed_indicators[k]}
                        keys={Object.keys(selected.observed_indicators[k])}
                      />
                    </div>
                  ),
              )}
              <form
                onSubmit={async (e) => {
                  e.preventDefault();
                  const data = Object.fromEntries(new FormData(e.target));
                  const result = await action("review/" + selected.id, {
                    ...data,
                    revoke: data.revoke === "on",
                  });
                  if (result) select(null);
                }}
              >
                <label>
                  Investigation outcome
                  <select name="outcome">
                    {["False positive", "Confirmed suspicious", "Resolved"].map(
                      (v) => (
                        <option key={v}>{v}</option>
                      ),
                    )}
                  </select>
                </label>
                <label>
                  Notes
                  <textarea
                    name="notes"
                    required
                    minLength={4}
                    maxLength={2000}
                  />
                </label>
                <label>
                  <input
                    type="checkbox"
                    name="revoke"
                    style={{ width: "auto", display: "inline" }}
                  />{" "}
                  Revoke affected session
                </label>
                <button className="button" disabled={busy}>
                  Save investigation
                </button>
              </form>
            </section>
          )}
        </>
      )}
      {tab === "Simulation" && (
        <section className="panel">
          <h3>Fictional account-takeover demonstration</h3>
          <p>
            Each scenario uses an exported fictional profile and runs through
            the selected trained model. The displayed decision is limited to
            this demonstration.
          </p>
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              setResult(
                await action(
                  "simulate",
                  Object.fromEntries(new FormData(e.target)),
                ),
              );
            }}
          >
            <label>
              Model
              <select name="version" required>
                {(model?.models || []).map((m) => (
                  <option key={m.model_version}>{m.model_version}</option>
                ))}
              </select>
            </label>
            <label>
              Scenario
              <select name="scenario">
                {[
                  "Normal login",
                  "Different typing",
                  "Unusual mouse",
                  "New device",
                  "Traveling user",
                  "Unauthorized login",
                  "Combined changes",
                ].map((s) => (
                  <option key={s}>{s}</option>
                ))}
              </select>
            </label>
            <button
              disabled={busy || !model?.models.length}
              className="button primary"
            >
              Run simulation
            </button>
          </form>
          {result && (
            <Details
              data={result}
              keys={[
                "fictional_user_id",
                "scenario",
                "model_version",
                "anomaly_score",
                "risk_score",
                "risk_level",
                "decision",
              ]}
            />
          )}
        </section>
      )}
    </>
  );
}
