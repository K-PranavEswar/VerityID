import { useEffect, useRef, useState } from "react";
import { api, problem } from "../services/api";
import { isRecovery } from "../hooks/useRecoveryLock";
import BehaviorExercise from "./BehaviorExercise";
export default function LoginChallenge({ initial, onSuccess, onExpired, recovery }) {
  const submitting = useRef(false);
  const [challenge, setChallenge] = useState(initial),
    [code, setCode] = useState(""),
    [message, msg] = useState(() => {
      const remaining = initial.recovery_attempts_remaining;
      if (remaining > 0 && remaining < 8 && initial.recovery_available)
        return `${remaining} recovery code attempt${remaining === 1 ? "" : "s"} remaining.`;
      return initial.message || "";
    }),
    [enrolled, setEnrolled] = useState(null),
    [busy, setBusy] = useState(false),
    [expiresAt, setExpiresAt] = useState(() =>
      initial.expires_in ? Date.now() + initial.expires_in * 1000 : null,
    ),
    [sample, setSample] = useState(null);
  // The login challenge expires before a full recovery lockout does.
  useEffect(() => {
    if (!expiresAt || enrolled || busy || !onExpired) return;
    const timer = setTimeout(onExpired, Math.max(0, expiresAt - Date.now()));
    return () => clearTimeout(timer);
  }, [expiresAt, enrolled, busy, onExpired]);
  const usingRecovery = challenge.recovery_only || isRecovery(code);
  const locked = usingRecovery &&
    (Boolean(recovery.countdown) || challenge.recovery_available === false);
  async function verify(values = {}, startRecovery = false) {
    if (submitting.current || (!startRecovery && locked)) return;
    submitting.current = true;
    setBusy(true);
    msg("");
    try {
      if (startRecovery) {
        const { data } = await api.post("/auth/challenge");
        setChallenge(data);
        setCode("");
        recovery.start(data.recovery_retry_after);
        setExpiresAt(Date.now() + data.expires_in * 1000);
        return;
      }
      const { data } = await api.post("/auth/challenge/verify", {
        code: code.trim(),
        recovery: usingRecovery,
        ...(sample ? { sample } : {}),
        ...values,
      });
      if (data.recovery_codes) {
        setCode("");
        setChallenge({});
        setEnrolled(data);
      } else if (data.challenge_required) {
        setCode("");
        setChallenge(data);
        msg(data.message || "");
      } else await onSuccess(data);
    } catch (e) {
      setCode("");
      if (recovery.handle(e)) return;
      if (e.response?.status === 401 && problem(e).includes("challenge expired")) {
        onExpired?.();
        return;
      }
      if (e.response?.status === 429) {
        setChallenge({ blocked: true, message: problem(e) });
      }
      msg(problem(e));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  if (enrolled) {
    const { recovery_codes, ...account } = enrolled;
    return (
      <section>
        <h3>Save your recovery codes</h3>
        <p>
          Store these one-time codes privately in case you lose your
          authenticator.
        </p>
        <pre>{recovery_codes.join("\n")}</pre>
        <button className="button primary" onClick={() => onSuccess(account)}>
          I saved these privately
        </button>
      </section>
    );
  }
  if (challenge.blocked) return <p role="alert">{challenge.message}</p>;
  return (
    <section>
      <h3>
        {challenge.enrollment
          ? "Set up administrator MFA"
          : "Complete authentication"}
      </h3>
      {challenge.enrollment && (
        <>
          <p>
            Add this private setup key to your authenticator app, then enter its
            six-digit code.
          </p>
          <code style={{ overflowWrap: "anywhere" }}>
            {challenge.enrollment.secret}
          </code>
        </>
      )}
      {challenge.behavior_required && !sample && (
        <BehaviorExercise
          onSave={async (value) => {
            setSample(value);
            await verify({ sample: value });
          }}
        />
      )}
      {challenge.recovery_required ? (
        <>
          <p>
            This login was denied. A one-time recovery code can verify account
            ownership.
          </p>
          <button
            className="button"
            disabled={busy}
            onClick={() => verify({}, true)}
          >
            Start verified recovery
          </button>
        </>
      ) : (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            verify();
          }}
        >
          {(challenge.mfa_required || challenge.enrollment) && (
            <label>
              {challenge.enrollment
                ? "Six-digit setup code"
                : challenge.recovery_only
                  ? "Recovery code"
                  : "Authenticator or recovery code"}
              <input
                required
                value={code}
                onChange={(e) => setCode(e.target.value)}
                autoComplete="one-time-code"
                inputMode={challenge.enrollment ? "numeric" : "text"}
                pattern={challenge.enrollment ? "[0-9]{6}" : undefined}
                maxLength={challenge.enrollment ? 6 : 100}
              />
            </label>
          )}
          {challenge.recovery_available === false && (
            <p>No unused recovery codes remain. Use your authenticator.</p>
          )}
          <button className="button primary" disabled={busy || locked}>
            {busy ? "Verifying…" : "Verify authentication"}
          </button>
        </form>
      )}
      {message && <p role="alert">{message}</p>}
    </section>
  );
}
