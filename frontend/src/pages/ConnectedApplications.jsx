import { useState } from "react";
import { Resource, Table, Details } from "../components/Data";
import { api, problem } from "../services/api";
import { Blocks } from "lucide-react";
import { Badge, Empty } from "../components/Common";
import { dateText } from "../utils/format";

function ApplicationList({ rows, action }) {
  if (!rows.length)
    return <Empty icon={Blocks}>No applications connected yet.</Empty>;
  return (
    <div className="application-list">
      {rows.map((app) => (
        <div className="application-row" key={app.id ?? app.origin}>
          <span className="timeline-icon">
            <Blocks size={19} />
          </span>
          <div>
            <strong>{app.name}</strong>
            <small>{app.origin}</small>
          </div>
          {app.connected_at && (
            <div>
              <small>Connected</small>
              {dateText(app.connected_at)}
            </div>
          )}
          <Badge>{app.active ? "Enabled" : "Disabled"}</Badge>
          {action?.(app)}
        </div>
      ))}
    </div>
  );
}

export default function ConnectedApplications({ personal = false }) {
  const [config, setConfig] = useState(null),
    [message, setMessage] = useState(""),
    [busy, setBusy] = useState(false);
  async function submit(call, reload) {
    setMessage("");
    setBusy(true);
    try {
      await call();
      reload();
    } catch (e) {
      setMessage(problem(e));
    } finally {
      setBusy(false);
    }
  }
  if (personal)
    return (
      <Resource path="/integration/applications">
        {(rows) => (
          <section className="panel">
            <h3>Applications linked to your identity</h3>
            <ApplicationList rows={rows} />
          </section>
        )}
      </Resource>
    );
  return (
    <Resource path="/integration/admin/overview">
      {(data, reload) => (
        <>
          <section className="panel">
            <h3>Application access</h3>
            <ApplicationList
              rows={data.applications}
              action={(a) => (
                <button
                  className="button"
                  disabled={busy}
                  onClick={() => {
                    if (
                      a.active &&
                      !window.confirm(
                        "Disable verification and end connected sessions for " +
                          a.name +
                          "?",
                      )
                    )
                      return;
                    submit(
                      () =>
                        api.put("/integration/admin/applications/" + a.id, {
                          active: !a.active,
                        }),
                      reload,
                    );
                  }}
                >
                  {a.active ? "Disable" : "Enable"}
                </button>
              )}
            />
            {message && <p role="alert">{message}</p>}
            {config ? (
              <div>
                <h3>Save the server configuration</h3>
                <p>
                  This secret is shown once. Keep it in the application server's
                  private configuration.
                </p>
                <Details
                  data={config}
                  keys={["application_id", "secret", "webhook_url"]}
                />
                <button className="button" onClick={() => setConfig(null)}>
                  Close
                </button>
              </div>
            ) : (
              <details>
                <summary className="button">Connect application</summary>
                <p>
                  Use HTTPS or local loopback HTTP. Configure the signed webhook
                  at /api/verity/webhook on this origin.
                </p>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    const values = Object.fromEntries(
                      new FormData(e.currentTarget),
                    );
                    submit(
                      async () =>
                        setConfig(
                          (
                            await api.post(
                              "/integration/admin/applications",
                              values,
                            )
                          ).data,
                        ),
                      reload,
                    );
                  }}
                >
                  <label>
                    Application name
                    <input required name="name" minLength={2} maxLength={80} />
                  </label>
                  <label>
                    Application origin
                    <input
                      name="origin"
                      type="url"
                      required
                      placeholder="https://app.example.org"
                    />
                  </label>
                  <button className="button primary" disabled={busy}>
                    Register application
                  </button>
                </form>
              </details>
            )}
          </section>
          <section className="panel">
            <h3>External identity decisions</h3>
            <Table
              rows={data.verifications}
              columns={[
                "subject_id",
                "user_id",
                "decision",
                "reason",
                "credential_id",
                "created_at",
              ]}
            />
          </section>
          <section className="panel">
            <h3>Webhook delivery history</h3>
            <Table rows={data.events} />
          </section>
        </>
      )}
    </Resource>
  );
}
