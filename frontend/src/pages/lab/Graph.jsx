import { useState, useEffect, useRef } from "react";
import cytoscape from "cytoscape";
import { api, problem } from "../../services/api";
import { useSession } from "../../context/Session";
const shapes = {
  user: "ellipse",
  device: "round-rectangle",
  phone: "diamond",
  token: "hexagon",
  ip: "triangle",
  email: "barrel",
};
const relations = [
  "uses_device",
  "connects_through",
  "owns_phone",
  "submits_identity",
  "registers_with",
];
export default function Graph() {
  const { dark } = useSession(),
    container = useRef(null),
    instance = useRef(null),
    sequence = useRef(0);
  const [layers, setLayers] = useState([]),
    [selected, setSelected] = useState(""),
    [query, setQuery] = useState(""),
    [root, setRoot] = useState(""),
    [relation, filter] = useState(""),
    [message, msg] = useState(""),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const id = ++sequence.current;
    setBusy(true);
    msg("");
    setLayers([]);
    setSelected("");
    api
      .get(
        root
          ? "/datasets/graph/" + encodeURIComponent(root)
          : "/datasets/graph",
        { params: { relation } },
      )
      .then(({ data }) => {
        if (sequence.current === id) {
          setLayers([data]);
          setSelected(data.center);
        }
      })
      .catch((e) => {
        if (sequence.current === id) msg(problem(e));
      })
      .finally(() => {
        if (sequence.current === id) setBusy(false);
      });
    return () => {
      sequence.current++;
    };
  }, [root, relation]);
  const nodes = new Map(
    layers.flatMap((l) => l.nodes.map((n) => [n.node_id, n])),
  );
  const edges = new Map(
    layers.flatMap((l) => l.edges.map((e) => [e.source + "|" + e.target, e])),
  );
  const node = nodes.get(selected),
    attached = [...edges.values()].filter(
      (e) => e.source === selected || e.target === selected,
    );
  useEffect(() => {
    if (!layers.length) return;
    const cy = cytoscape({
      container: container.current,
      elements: [
        ...[...nodes.values()].map((n) => ({
          data: {
            id: n.node_id,
            label:
              n.node_type === "token"
                ? "Token " + n.value.slice(0, 7)
                : n.value,
            kind: n.node_type,
            shape: shapes[n.node_type],
          },
        })),
        ...[...edges].map(([id, e]) => ({
          data: { id, source: e.source, target: e.target },
        })),
      ],
      layout: {
        name: "cose",
        animate: false,
        padding: 45,
        randomize: true,
        nodeRepulsion: () => 9000,
      },
      minZoom: 0.15,
      maxZoom: 4,
      style: [
        {
          selector: "node",
          style: {
            shape: "data(shape)",
            label: "data(label)",
            "font-size": 10,
            color: dark ? "#e9ece9" : "#262926",
            "text-valign": "bottom",
            "text-margin-y": 5,
            "background-color": dark ? "#b3bbb3" : "#677067",
            width: 27,
            height: 27,
          },
        },
        {
          selector: 'node[kind="user"]',
          style: {
            "background-color": dark ? "#f3f5f3" : "#232923",
            width: 36,
            height: 36,
          },
        },
        {
          selector: "edge",
          style: { width: 1.5, "line-color": dark ? "#626a62" : "#bbc2bb" },
        },
        {
          selector: ":selected",
          style: {
            "border-width": 3,
            "border-color": dark ? "#fff" : "#181b18",
          },
        },
      ],
    });
    instance.current = cy;
    cy.on("tap", "node", (evt) => setSelected(evt.target.id()));
    return () => {
      cy.destroy();
      instance.current = null;
    };
  }, [layers, dark]);
  const own = layers.filter((l) => l.center === selected),
    loaded = own.reduce((n, l) => n + l.edges.length, 0);
  async function expand() {
    const id = sequence.current;
    setBusy(true);
    msg("");
    try {
      const { data } = await api.get("/datasets/graph", {
        params: { node: selected, offset: loaded, relation },
      });
      if (sequence.current === id) setLayers((v) => [...v, data]);
    } catch (e) {
      if (sequence.current === id) msg(problem(e));
    } finally {
      if (sequence.current === id) setBusy(false);
    }
  }
  return (
    <>
      <div className="filters">
        <form
          className="actions"
          onSubmit={(e) => {
            e.preventDefault();
            setRoot(query.trim().toUpperCase());
          }}
        >
          <input
            aria-label="Graph account ID"
            placeholder="Account ID (e.g. U0000001)"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          <button className="smallbutton">Find account</button>
        </form>
        <select
          aria-label="Relationship type"
          value={relation}
          onChange={(e) => filter(e.target.value)}
        >
          <option value="">All relationships</option>
          {relations.map((r) => (
            <option key={r}>{r}</option>
          ))}
        </select>
      </div>
      {message && <p className="error">{message}</p>}
      {busy && <small>Loading neighborhood…</small>}
      <div
        className="graphcanvas"
        ref={container}
        aria-label="Synthetic identity relationship graph"
      />
      <div className="actions">
        {["Zoom in", "Zoom out", "Fit graph"].map((s, i) => (
          <button
            className="smallbutton"
            key={s}
            onClick={() => {
              const c = instance.current;
              if (c)
                i === 2
                  ? c.fit(undefined, 40)
                  : c.zoom(c.zoom() * (i === 0 ? 1.25 : 0.8));
            }}
          >
            {s}
          </button>
        ))}
      </div>
      <small>Drag to pan. Select a node to inspect its connections.</small>
      {node && (
        <section className="panel">
          <h3>
            {node.node_type} · {node.value}
          </h3>
          {selected === layers[0]?.center &&
            layers[0]?.simulated_label !== undefined && (
              <p>
                Simulation label ·{" "}
                {layers[0].simulated_label ? "Fraudulent" : "Genuine"}
              </p>
            )}
          <div className="actions">
            <button
              className="smallbutton"
              disabled={busy || (own.length > 0 && loaded >= own[0].total)}
              onClick={expand}
            >
              {loaded ? "Load more connections" : "Expand connections"}
            </button>
            <button
              className="smallbutton"
              disabled={layers.length < 2}
              onClick={() => {
                setLayers((v) => v.slice(0, -1));
                setSelected(layers[0].center);
              }}
            >
              Collapse last expansion
            </button>
          </div>
          <div className="tablescroll">
            <table>
              <thead>
                <tr>
                  <th>Connected node</th>
                  <th>Relationship</th>
                  <th>Observed at</th>
                </tr>
              </thead>
              <tbody>
                {attached.map((e) => {
                  const other = e.source === selected ? e.target : e.source;
                  return (
                    <tr key={other}>
                      <td>
                        <button
                          className="textlink"
                          onClick={() => setSelected(other)}
                        >
                          {other}
                        </button>
                      </td>
                      <td>{e.relation}</td>
                      <td>{e.observed_at}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </>
  );
}
