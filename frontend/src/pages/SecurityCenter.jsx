import { useRef, useState } from "react";
import { Resource, Table, Details } from "../components/Data";
import { api, problem } from "../services/api";
import { useSession } from "../context/Session";
import BehaviorExercise from "../components/BehaviorExercise";
import LoginChallenge from "../components/LoginChallenge";
import { useRecoveryLock } from "../hooks/useRecoveryLock";
export default function SecurityCenter() {
  const recovery = useRecoveryLock();
  const submitting = useRef(false);
  const { user, refresh } = useSession(),
    [version, bump] = useState(0),
    [message, msg] = useState(""),
    [setup, setSetup] = useState(null),
    [codes, setCodes] = useState([]),
    [challenge, setChallenge] = useState(null),
    [busy, setBusy] = useState(false);
  async function action(path, data, method = "post") {
    if (submitting.current) return null;
    submitting.current = true;
    setBusy(true);
    msg("");
    try {
      const r = await api.request({ url: path, method, data });
      if (path === "/auth/challenge")
        recovery.start(r.data.recovery_retry_after);
      bump((v) => v + 1);
      return r.data;
    } catch (e) {
      if (!recovery.handle(e)) msg(problem(e));
      return null;
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  return (
    <>
      <Resource key={"overview" + version} path="/behavior/overview">
        {(data) => (
          <section className="panel">
            <h3>Security overview</h3>
            <Details data={data} keys={Object.keys(data)} />
          </section>
        )}
      </Resource>
      {message && <p role="status">{message}</p>}
      {recovery.countdown && <p role="timer">{recovery.countdown}</p>}
      <Resource key={"profile" + version} path="/behavior/profile">
        {(p) => (
          <section className="panel">
            <h3>Behavioral profile</h3>
            <Details
              data={p}
              keys={[
                "profile_status",
                "sample_count",
                "minimum_samples",
                "updated_at",
              ]}
            />
            <p>
              Enrollment uses numerical summaries from the practice exercises.
              Saved samples establish your personal baseline. Withdrawal stops
              new collection. Deleting the profile removes its samples and
              stored measurement details.
            </p>
            <div className="actions">
              <button
                className="button"
                disabled={busy}
                onClick={async () => {
                  await action("/behavior/consent", { enabled: !p.consent });
                  await refresh();
                }}
              >
                {p.consent
                  ? "Withdraw consent"
                  : "I consent to behavioral collection"}
              </button>
              <button
                className="button"
                disabled={busy || !p.sample_count}
                onClick={async () => {
                  if (
                    confirm(
                      "Delete your behavioral profile, samples and stored measurement details?",
                    )
                  ) {
                    await action("/behavior/profile", undefined, "delete");
                    await refresh();
                  }
                }}
              >
                Delete profile
              </button>
            </div>
            {p.consent && user.verification_status === "Verified" && (
              <BehaviorExercise
                beforeStart={async () => {
                  if (!(await api.get("/behavior/profile")).data.consent)
                    throw Error("Consent required");
                }}
                onSave={async (sample) => {
                  await api.post("/behavior/enrollment", sample);
                  bump((v) => v + 1);
                }}
              />
            )}
            <p>
              Complete {p.minimum_samples} short exercises to enroll. Each
              accepted exercise requires a recently authenticated session.
            </p>
          </section>
        )}
      </Resource>
      <Resource key={"mfa" + version} path="/auth/security">
        {(s) => (
          <section className="panel">
            <h3>Authenticator protection</h3>
            <Details data={s} keys={Object.keys(s)} />
            {(s.session_status === "Restricted" || s.mfa_enabled) && (
              <button
                className="button primary"
                disabled={busy}
                onClick={async () => {
                  const c = await action("/auth/challenge");
                  if (c) setChallenge(c);
                }}
              >
                Verify this session for sensitive actions
              </button>
            )}
            {challenge && (
              <LoginChallenge
                initial={challenge}
                recovery={recovery}
                onExpired={() => {
                  setChallenge(null);
                  msg("Authentication challenge expired. Start a new verification.");
                }}
                onSuccess={async () => {
                  setChallenge(null);
                  await refresh();
                  bump((v) => v + 1);
                }}
              />
            )}
            {!s.mfa_enabled ? (
              <>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const result = await action(
                      "/auth/mfa/setup",
                      Object.fromEntries(new FormData(e.target)),
                    );
                    if (result) setSetup(result);
                    else setSetup(null);
                    e.target.reset();
                  }}
                >
                  <label>
                    Current password
                    <input
                      name="password"
                      type="password"
                      required
                      autoComplete="current-password"
                    />
                  </label>
                  <button className="button" disabled={busy}>
                    Set up authenticator
                  </button>
                </form>
                {setup && (
                  <>
                    <p>Setup expires in {Math.ceil(setup.expires_in / 60)} minutes. Use automatic time on your authenticator device. Repeated setup requests reuse the current key.</p>
                    <p>
                      In your authenticator app, add a time-based account named
                      VerityID with this setup key.
                    </p>
                    <code style={{ overflowWrap: "anywhere" }}>
                      {setup.secret}
                    </code>
                    <p>
                      <a className="textlink" href={setup.provisioning_uri}>
                        Open authenticator setup
                      </a>
                    </p>
                    <form
                      onSubmit={async (e) => {
                        e.preventDefault();
                        const result = await action(
                          "/auth/mfa/enable",
                          Object.fromEntries(new FormData(e.target)),
                        );
                        if (result) {
                          setCodes(result.recovery_codes);
                          setSetup(null);
                        }
                      }}
                    >
                      <label>
                        Authenticator code
                        <input
                          name="code"
                          inputMode="numeric"
                          pattern="[0-9]{6}"
                          required
                          autoComplete="one-time-code"
                        />
                      </label>
                      <button disabled={busy} className="button primary">
                        Enable MFA
                      </button>
                    </form>
                  </>
                )}
              </>
            ) : (
              <details>
                <summary>Reset MFA with verified recovery</summary>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (confirm("Reset MFA and revoke your other sessions?"))
                      await action(
                        "/auth/mfa/reset",
                        Object.fromEntries(new FormData(e.target)),
                      );
                    e.target.reset();
                  }}
                >
                  <label>
                    Current password
                    <input
                      type="password"
                      name="password"
                      required
                      autoComplete="current-password"
                    />
                  </label>
                  <label>
                    Unused recovery code
                    <input
                      name="code"
                      autoComplete="off"
                      required={s.authentication_level !== "Recovery"}
                    />
                  </label>
                  <p>
                    A session authenticated with a recovery code can reset MFA
                    using the current password.
                  </p>
                  <button
                    disabled={busy || Boolean(recovery.countdown && s.authentication_level !== "Recovery")}
                    className="button"
                  >
                    Reset MFA
                  </button>
                </form>
              </details>
            )}
          </section>
        )}
      </Resource>
      {codes.length > 0 && (
        <section className="panel">
          <h3>Save your recovery codes</h3>
          <p>
            Each code can be used once. Keep these codes privately before
            closing this panel.
          </p>
          <pre style={{ whiteSpace: "pre-wrap" }}>{codes.join("\n")}</pre>
          <button className="button" onClick={() => setCodes([])}>
            I saved the codes
          </button>
        </section>
      )}
      <Resource key={"sessions" + version} path="/auth/sessions">
        {(rows) => (
          <section className="panel">
            <h3>Active sessions</h3>
            <Table
              rows={rows.map((r) => ({ ...r, id: r.session_id }))}
              columns={[
                "browser",
                "operating_system",
                "authentication_level",
                "session_status",
                "current",
                "login_timestamp",
              ]}
              action={(r) => (
                <button
                  className="smallbutton"
                  disabled={busy}
                  onClick={async () => {
                    if (confirm("Revoke this session?")) {
                      await action("/auth/sessions/revoke", {
                        session_id: r.session_id,
                      });
                      if (r.current) await refresh();
                    }
                  }}
                >
                  Revoke
                </button>
              )}
            />
          </section>
        )}
      </Resource>
      <Resource key={"activity" + version} path="/auth/account-activity">
        {(r) => (
          <>
            <section className="panel">
              <h3>Trusted devices</h3>
              <Table
                rows={r.devices}
                columns={[
                  "browser",
                  "operating_system",
                  "last_seen",
                  "is_trusted",
                ]}
              />
              <p>
                Manage device trust in the devices section of your workspace.
              </p>
            </section>
            <section className="panel">
              <h3>Recent login attempts</h3>
              <Table rows={r.logins} />
            </section>
            <section className="panel">
              <h3>Security notifications</h3>
              <Table rows={r.notifications} />
            </section>
          </>
        )}
      </Resource>
    </>
  );
}
