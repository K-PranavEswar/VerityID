import { useEffect, useRef, useState } from "react";
import cytoscape from "cytoscape";
import { api, problem } from "../services/api";
import { Resource, Table, Details } from "../components/Data";
import { useSession } from "../context/Session";

function OperationalGraph({ userId }) {
  const ref = useRef(),
    cy = useRef(),
    { dark } = useSession(),
    [center, setCenter] = useState(userId),
    [expansion, setExpansion] = useState(0),
    [layers, setLayers] = useState([]),
    [node, select] = useState(null),
    [error, msg] = useState("");
  useEffect(() => {
    let live = true;
    api
      .get("/ml/explanation/" + center)
      .then((r) => {
        if (live) setLayers((v) => [...v, r.data.graph]);
      })
      .catch((e) => msg(problem(e)));
    return () => {
      live = false;
    };
  }, [center, expansion]);
  useEffect(() => {
    if (!layers.length) return;
    const nodes = new Map(
        layers.flatMap((g) => g.nodes.map((n) => [n.node_id, n])),
      ),
      edges = new Map(
        layers.flatMap((g) =>
          g.edges.map((e) => [e.source + "|" + e.target, e]),
        ),
      );
    cy.current = cytoscape({
      container: ref.current,
      elements: [
        ...[...nodes.values()].map((n) => ({
          data: {
            id: n.node_id,
            label: n.value,
            kind: n.node_type,
            risk: n.risk_level,
          },
        })),
        ...[...edges].map(([id, e]) => ({
          data: { id, source: e.source, target: e.target, label: e.relation },
        })),
      ],
      layout: { name: "cose", animate: false },
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "font-size": 9,
            "background-color": "#7e897e",
            color: dark ? "#eee" : "#222",
            "text-valign": "bottom",
            "text-margin-y": 6,
          },
        },
        {
          selector: 'node[kind="user"]',
          style: { shape: "round-rectangle", "background-color": "#a4aca4" },
        },
        {
          selector: 'node[risk="High"]',
          style: { "background-color": "#aa4444" },
        },
        {
          selector: 'node[risk="Medium"]',
          style: { "background-color": "#b58a36" },
        },
        {
          selector: 'node[risk="Low"]',
          style: { "background-color": "#4f8866" },
        },
        { selector: "edge", style: { "line-color": "#929a92", width: 1.5 } },
        {
          selector: ":selected",
          style: { "border-width": 3, "border-color": dark ? "#fff" : "#111" },
        },
      ],
    });
    cy.current.on("tap", "node", (e) => select(e.target.data()));
    return () => cy.current.destroy();
  }, [layers, dark]);
  return (
    <section className="panel">
      <h3>Observed identity relationships</h3>
      <div ref={ref} style={{ height: 340 }} />
      {error && <p className="error">{error}</p>}
      <div className="actions">
        <button className="smallbutton" onClick={() => cy.current?.fit()}>
          Fit graph
        </button>
        <button
          className="smallbutton"
          onClick={() => cy.current?.zoom(cy.current.zoom() * 1.2)}
        >
          Zoom in
        </button>
        <button
          className="smallbutton"
          onClick={() => cy.current?.zoom(cy.current.zoom() * 0.8)}
        >
          Zoom out
        </button>
        <button
          className="smallbutton"
          disabled={!node || node.kind !== "user"}
          onClick={() => {setCenter(node.id);setExpansion(value=>value+1)}}
        >
          Expand selected account
        </button>
        <button
          className="smallbutton"
          disabled={layers.length < 2}
          onClick={() => setLayers((v) => v.slice(0, -1))}
        >
          Collapse expansion
        </button>
      </div>
      {node && (
        <p>
          {node.kind} · {node.label}
        </p>
      )}
      {node && <Table rows={[...new Map(layers.flatMap(graph=>graph.edges)
        .filter(edge=>edge.source===node.id||edge.target===node.id)
        .map(edge=>[edge.source+"|"+edge.target,{id:edge.source+"|"+edge.target,...edge}])).values()]}
        columns={["source","relation","target"]}/>}
      <p>
        Attribute values are masked. Drag to pan and select an account to expand
        its observed connections.
      </p>
    </section>
  );
}

export default function FraudDetection({reviewsOnly=false}) {
  const [tab, setTab] = useState(reviewsOnly?"Predictions":"Models"),
    [state, setState] = useState({ state: "idle" }),
    [version, setVersion] = useState(""),
    [refresh, bump] = useState(0),
    [error, msg] = useState(""),
    [busy, setBusy] = useState(false),
    [selected, choose] = useState(""),
    [q, search] = useState(""),
    [risk, filter] = useState(""),
    [page, setPage] = useState(1);
  useEffect(() => {
    if(reviewsOnly)return;
    let live = true,
      timer;
    async function poll() {
      try {
        const r = await api.get("/ml/training/status");
        if (live) {
          setState(r.data);
          timer = setTimeout(poll, r.data.state === "running" ? 1500 : 5000);
        }
      } catch (e) {
        if (live) msg(problem(e));
      }
    }
    poll();
    return () => {
      live = false;
      clearTimeout(timer);
    };
  }, [refresh,reviewsOnly]);
  async function action(path, data) {
    setBusy(true);
    msg("");
    try {
      const r = await api.post("/ml/" + path, data, { timeout: 120000 });
      bump((v) => v + 1);
      return r.data;
    } catch (e) {
      msg(problem(e));
    } finally {
      setBusy(false);
    }
  }
  const tabs = reviewsOnly?[]:["Models", "Training", "Predictions"];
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
      <p>
        Evaluation uses synthetic accounts. Scores are model outputs and require
        administrator review for operational decisions.
      </p>
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {!reviewsOnly&&<div role="status" className="panel">
        {state.stage || state.message || state.state}
        {state.epoch !== undefined && (
          <p>
            Epoch {state.epoch}
            {state.max_epochs ? " / " + state.max_epochs : ""} · Training loss{" "}
            {state.train_loss?.toFixed(4) || "—"} · Validation loss{" "}
            {state.validation_loss?.toFixed(4) || "—"} · Validation PR-AUC{" "}
            {state.validation_pr_auc?.toFixed(4) || "—"}
          </p>
        )}
      </div>}
      {tab === "Training" && (
        <>
          <form
            className="panel"
            onSubmit={async (e) => {
              e.preventDefault();
              if (
                !confirm(
                  "Start a new CPU training job on the active synthetic dataset?",
                )
              )
                return;
              const data = Object.fromEntries(
                [...new FormData(e.target)].map(([k, v]) => [
                  k,
                  k === "device" ? v : Number(v),
                ]),
              );
              await action("train", data);
            }}
          >
            <h3>GraphSAGE training</h3>
            <div className="formgrid">
              {[
                ["epochs", 100, 1, 200, 1],
                ["patience", 15, 1, 40, 1],
                ["hidden", 64, 8, 128, 1],
                ["dropout", 0.3, 0, 0.7, 0.01],
                ["learning_rate", 0.001, 0.00001, 0.1, 0.00001],
                ["batch_size", 128, 16, 512, 1],
                ["neighbors", 24, 1, 64, 1],
                ["max_fpr", 0.05, 0.001, 0.2, 0.001],
                ["seed", 42, 0, 2147483647, 1],
              ].map(([k, value, min, max, step]) => (
                <label key={k}>
                  {k.replaceAll("_", " ")}
                  <input
                    name={k}
                    type="number"
                    defaultValue={value}
                    required
                    min={min}
                    max={max}
                    step={step}
                  />
                </label>
              ))}
              <label>
                Training device
                <select name="device">
                  <option value="cpu">CPU</option>
                  <option value="cuda">CUDA GPU</option>
                </select>
              </label>
            </div>
            <button
              disabled={busy || state.state === "running"}
              className="button primary"
            >
              Start Training
            </button>
          </form>
          <Resource key={refresh + state.state} path="/ml/training/history">
            {(rows) => (
              <>
                {rows.map((r) => (
                  <section className="panel" key={r.id}>
                    <h3>{r.model_version}</h3>
                    <Table
                      rows={r.history.map((x) => ({ ...x, id: x.epoch }))}
                    />
                  </section>
                ))}
              </>
            )}
          </Resource>
        </>
      )}
      {tab === "Models" && (
        <>
          <Resource key={refresh + state.state} path="/ml/model/status">
            {(rows) =>
              rows.length ? (
                <Table
                  rows={rows}
                  columns={[
                    "model_name",
                    "model_version",
                    "model_status",
                    "dataset_version",
                    "trained_at",
                    "precision",
                    "recall",
                    "f1_score",
                    "pr_auc",
                  ]}
                  action={(r) => (
                    <div className="actions">
                      <button
                        className="smallbutton"
                        onClick={() => setVersion(r.model_version)}
                      >
                        View results
                      </button>
                      <button
                        className="smallbutton"
                        disabled={busy || r.model_status === "Active"}
                        onClick={() => {
                          if (
                            confirm(
                              "Activate " +
                                r.model_version +
                                " for new registrations?",
                            )
                          )
                            action("model/activate", {
                              version: r.model_version,
                            });
                        }}
                      >
                        Activate
                      </button>
                    </div>
                  )}
                />
              ) : (
                <p>Train a model to view evaluation results.</p>
              )
            }
          </Resource>
          {version && (
            <Resource
              key={version + refresh}
              path={"/ml/model/metrics?version=" + version}
            >
              {(r) => (
                <section className="panel">
                  <h3>Measured held-out evaluation</h3>
                  <Details
                    data={r.metadata}
                    keys={[
                      "model_version",
                      "trained_at",
                      "dataset_size",
                      "test_accounts",
                      "epochs_completed",
                      "reload_verified",
                    ]}
                  />
                  <Table
                    rows={Object.entries(r.metrics)
                      .filter(([k]) =>
                        ["graphsage", "logistic_regression"].includes(k),
                      )
                      .map(([model, v]) => ({ id: model, model, ...v }))}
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
                  <p>
                    Medium risk begins at {r.thresholds.medium.toFixed(2)}. High
                    risk begins at {r.thresholds.high.toFixed(2)}. Validation
                    FPR budget {(r.thresholds.max_fpr * 100).toFixed(1)}%.
                  </p>
                  <button
                    disabled={busy}
                    className="button"
                    onClick={async () => {
                      const result = await action("model/evaluate", {
                        version,
                      });
                      if (result)
                        msg(
                          "Evaluation completed. Test F1 " +
                            result.f1_score.toFixed(4),
                        );
                    }}
                  >
                    Evaluate saved model
                  </button>
                  <div className="formgrid">
                    {[
                      "training_curves",
                      "confusion_matrix",
                      "roc_curve",
                      "precision_recall_curve",
                    ].map((name) => (
                      <img
                        alt={name.replaceAll("_", " ")}
                        key={name}
                        src={
                          "/api/ml/model/plot/" + name + "?version=" + version
                        }
                        style={{ width: "100%", marginTop: 18 }}
                      />
                    ))}
                  </div>
                </section>
              )}
            </Resource>
          )}
        </>
      )}
      {tab === "Predictions" && (
        <>
          <div className="filters">
            <input
              aria-label="Search analyzed accounts"
              placeholder="Search account name, ID or email"
              value={q}
              onChange={(e) => {
                search(e.target.value);
                setPage(1);
              }}
            />
            <select
              aria-label="Risk filter"
              value={risk}
              onChange={(e) => {
                filter(e.target.value);
                setPage(1);
              }}
            >
              <option value="">All risk levels</option>
              {["Low", "Medium", "High"].map((k) => (
                <option key={k}>{k}</option>
              ))}
            </select>
          </div>
          <Resource
            key={refresh}
            path={"/ml/predictions?" + new URLSearchParams({ q, risk, page })}
          >
            {(r) => (
              <>
                <div className="statgrid">
                  {Object.entries(r.stats).map(([k, v]) => (
                    <div className="stat" key={k}>
                      <small>{k.replaceAll("_", " ")}</small>
                      <strong>{v}</strong>
                    </div>
                  ))}
                </div>
                <Table
                  rows={r.records}
                  columns={[
                    "user_id",
                    "prediction_status",
                    "risk_score",
                    "risk_level",
                    "review_status",
                    "predicted_at",
                  ]}
                  action={(row) => (
                    <button
                      className="smallbutton"
                      onClick={() => choose(row.user_id)}
                    >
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
                    Page {page} · {r.total} accounts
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
          <Resource path="/admin/users">
            {(users) => (
              <label>
                Select an account for analysis
                <select
                  value={selected}
                  onChange={(e) => choose(e.target.value)}
                >
                  <option value="">Choose account</option>
                  {users.map((u) => (
                    <option key={u.id} value={u.id}>
                      {u.full_name} · {u.email}
                    </option>
                  ))}
                </select>
              </label>
            )}
          </Resource>
          {selected && (
            <>
              <button
                className="button primary"
                disabled={busy}
                onClick={() => action("predict/" + selected)}
              >
                Analyze account
              </button>
              <Resource
                key={selected + refresh}
                path={"/ml/predictions/" + selected}
              >
                {(r) => (
                  <>
                    <section className="panel">
                      <Details
                        data={r.user}
                        keys={[
                          "full_name",
                          "email",
                          "verification_status",
                          "account_status",
                        ]}
                      />
                      {r.predictions.map((p, i) => (
                        <section key={p.id} className="panel">
                          <h3>
                            {p.prediction_status} ·{" "}
                            {p.risk_level || "Awaiting assessment"}{" "}
                            {p.risk_score?.toFixed(2)}
                          </h3>
                          <p>{p.recommended_action}</p>
                          <Details
                            data={p}
                            keys={[
                              "model_version",
                              "predicted_at",
                              "review_status",
                              "review_notes",
                            ]}
                          />
                          {p.relationship_indicators.observed_counts && (
                            <Details
                              data={p.relationship_indicators.observed_counts}
                              keys={Object.keys(
                                p.relationship_indicators.observed_counts,
                              )}
                            />
                          )}
                          <p>
                            These counts describe observed relationships. They
                            are not model attribution.
                          </p>
                          {i === 0 && (
                            <form
                              onSubmit={(e) => {
                                e.preventDefault();
                                action(
                                  "review/" + p.id,
                                  Object.fromEntries(new FormData(e.target)),
                                );
                              }}
                            >
                              <label>
                                Review outcome
                                <select name="status">
                                  {[
                                    "Additional verification",
                                    "Confirmed fraud",
                                    "False positive",
                                    "Resolved",
                                  ].map((s) => (
                                    <option key={s}>{s}</option>
                                  ))}
                                </select>
                              </label>
                              <label>
                                Investigation notes
                                <textarea
                                  name="notes"
                                  required
                                  minLength={4}
                                  maxLength={2000}
                                />
                              </label>
                              <button disabled={busy} className="button">
                                Save investigation
                              </button>
                            </form>
                          )}
                        </section>
                      ))}
                    </section>
                  </>
                )}
              </Resource>
              <OperationalGraph key={selected} userId={selected} />
            </>
          )}
        </>
      )}
    </>
  );
}
