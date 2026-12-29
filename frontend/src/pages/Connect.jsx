import { useEffect, useRef, useState } from "react";
import { Fingerprint as PrintIcon, LoaderCircle, TimerOff } from "lucide-react";
import { Link } from "react-router-dom";
import { api, problem } from "../services/api";
import { useSession } from "../context/Session";
import { isRecovery, useRecoveryLock } from "../hooks/useRecoveryLock";
import { label } from "../utils/format";
import { PublicHeader } from "../components/Common";
import { importVault, exportVault, downloadVault } from "../services/zk/vault";

function prove(data) {
  return new Promise((resolve, reject) => {
    const worker = new Worker(
      new URL("../services/zk/proof.worker.js", import.meta.url),
      { type: "module" },
    );
    const finish = (error, value) => {
      clearTimeout(timer);
      worker.terminate();
      error ? reject(error) : resolve(value);
    };
    const timer = setTimeout(
      () => finish(Error("Verification timed out. Please retry.")),
      120000,
    );
    worker.onerror = () =>
      finish(Error("Browser verification could not start."));
    worker.onmessage = ({ data }) => {
      if (data.error) finish(Error(data.error));
      else if (data.done) finish(null, data);
    };
    worker.postMessage(data);
  });
}
const proofBody = (c, p) => ({
  challenge_reference: c.challenge_reference,
  verification_session_reference: c.verification_session_reference,
  circuit_version: c.circuit_version,
  proof: p.proof,
  public_signals: p.public_signals,
  generation_duration: p.generation_duration,
});
export default function Connect({
  personal = false,
  password,
  requestToken,
  onComplete,
}) {
  const { user, ready, setUser, refresh } = useSession();
  const [token] = useState(() => requestToken || location.hash.slice(1));
  const challengeStarted = useRef(false);
  const submittingCode = useRef(false);
  const recovery = useRecoveryLock();
  const binding = useRef(null);
  const automatic = useRef(false);
  const [context, setContext] = useState(
      personal ? { application: "VerityID" } : null,
    ),
    [expired, setExpired] = useState(false),
    [step, setStep] = useState(null),
    [message, msg] = useState(""),
    [busy, setBusy] = useState(false),
    [setup, setSetup] = useState(null),
    [codes, setCodes] = useState([]);
  const destination = "/connect#" + token;
  async function action(fn) {
    setBusy(true);
    msg("");
    try {
      await fn();
    } catch (e) {
      const status = e.response?.status;
      const detail = e.response?.data?.detail;
      if (recovery.handle(e)) {
        challengeStarted.current = false;
        return;
      }
      if (status === 403 && detail === "Invalid request token") {
        setUser(null);
        setStep(null);
        setSetup(null);
        challengeStarted.current = false;
        msg("Sign in again to resume your secure verification.");
        return;
      }
      if (status === 401 && e.config?.url?.startsWith("/integration/")) {
        setUser(null);
        setStep(null);
      }
      if (
        status === 429 &&
        (step?.stage === "mfa" || e.response.headers["retry-after"])
      ) {
        setStep({ stage: "locked" });
        setSetup(null);
        challengeStarted.current = false;
        msg(problem(e));
        return;
      }
      if (
        status === 401 &&
        detail?.startsWith("Authentication challenge expired")
      )
        challengeStarted.current = false;
      if (status === 409 && e.config?.url === "/auth/mfa/enable") {
        setSetup(null);
        setStep(null);
      }
      if (["review", "processing"].includes(step?.stage)) setStep(null);
      msg(
        e.response
          ? problem(e)
          : e.name === "OperationError"
            ? "Cannot unlock your credential. Check your passphrase and backup."
            : e.message || "Verification could not finish. Please retry.",
      );
    } finally {
      setBusy(false);
    }
  }
  async function nextStep(confirmed) {
    // A review hold permits fresh evidence for the reviewer, never issuance.
    if (personal && user.administrator_review_required) {
      const { data } = await api.post("/identity/reverify", {});
      if (!data.challenge) throw Error(data.status.decision_reason);
      return { stage: "verify", ...data };
    }
    if (personal) return (await api.post("/zk/issuance/personal", {})).data;
    return (
      await api.post("/integration/onboarding/prepare", { token, confirmed })
    ).data;
  }
  async function prepare(confirmed) {
    let r;
    try {
      r = await nextStep(confirmed);
    } catch (error) {
      if (
        error.response?.status !== 503 ||
        !error.response.headers["retry-after"]
      )
        throw error;
      // Retry only the idempotent status check, never a code or a signed transaction.
      r = {
        stage: "processing",
        retry: true,
        message:
          "Waiting for the credential registry. We’ll retry automatically.",
      };
    }
    if (r.stage === "restart") {
      location.replace(r.origin + "/#verity-start");
      return;
    }
    if (r.stage === "share") {
      location.replace(r.origin + "/#verity-profile=" + r.code);
      return;
    }
    if (
      r.stage === "issue" &&
      !sessionStorage.getItem("verity-binding:" + r.offer.reference) &&
      binding.current?.reference !== r.offer.reference
    ) {
      // Prepare the binding proof locally. The issuer receives only the proof and public signals.
      binding.current = {
        reference: r.offer.reference,
        proof: prove({
          operation: "issuance",
          offer: r.offer,
          circuit: "credential_binding",
        }).catch((error) => ({ error })),
      };
    }
    if (r.mfa_action === "enroll" && password && !setup) {
      setSetup((await api.post("/auth/mfa/setup", { password })).data);
    }
    setStep(r);
    msg(r.message || "");
  }
  useEffect(() => {
    if (expired || !["review", "processing"].includes(step?.stage) || busy)
      return;
    const timer = setTimeout(
      () => {
        if (!document.hidden) action(() => prepare(false));
        else setStep({ ...step });
      },
      step.stage === "review" || step.retry ? 5000 : 2000,
    );
    return () => clearTimeout(timer);
  }, [step, busy, expired]);
  useEffect(() => {
    if (!context?.expires_at) return;
    // FastAPI serializes the database's UTC timestamp without a time zone.
    const timestamp = context.expires_at;
    const until =
      Date.parse(
        /[Z+]|-\d\d:\d\d$/.test(timestamp) ? timestamp : timestamp + "Z",
      ) - Date.now();
    const timer = setTimeout(() => setExpired(true), Math.max(0, until));
    return () => clearTimeout(timer);
  }, [context]);
  useEffect(() => {
    if (personal) return;
    api
      .post("/integration/holder/context", { token })
      .then((r) => setContext(r.data))
      .catch((e) => {
        if (e.response?.status === 410) setExpired(true);
        else msg(problem(e));
      });
  }, [token]);
  useEffect(() => {
    if (context && user?.role === "User" && !expired)
      action(() => prepare(false));
  }, [user?.id, context, expired]);
  async function verifyCode(e) {
    e.preventDefault();
    if (submittingCode.current || busy) return;
    const form = e.currentTarget,
      code = new FormData(form).get("code").trim();
    if (!code) return msg("Enter the code from your authenticator.");
    if (recovery.countdown && isRecovery(code)) return;
    submittingCode.current = true;
    await action(async () => {
      if (setup) {
        const result = (await api.post("/auth/mfa/enable", { code })).data;
        setCodes(result.recovery_codes);
        setSetup(null);
      } else if (step.mfa_action === "verify") {
        // Retry an incorrect code against the same bounded challenge.
        if (!challengeStarted.current) {
          const { data } = await api.post("/auth/challenge", {});
          recovery.start(data.recovery_retry_after);
          if (isRecovery(code) && data.recovery_retry_after) return;
          if (isRecovery(code) && !data.recovery_available)
            throw Error("No unused recovery codes remain. Use your authenticator.");
          challengeStarted.current = true;
        }
        const { data } = await api.post("/auth/challenge/verify", {
          code,
          recovery: isRecovery(code),
        });
        if (data.challenge_required) throw Error(data.message);
        challengeStarted.current = false;
      } else {
        return prepare(false);
      }
      form.reset();
      setStep(null);
      msg("Authentication complete. Checking your credential…");
      await prepare(true);
    });
    submittingCode.current = false;
  }
  useEffect(() => {
    if (
      !busy &&
      !codes.length &&
      password &&
      !automatic.current &&
      ["issue", "verify", "resume"].includes(step?.stage)
    ) {
      automatic.current = true;
      finish();
    }
  }, [busy, codes, step, password]);
  async function finish(event) {
    event?.preventDefault();
    const form = event?.currentTarget,
      values = form ? new FormData(form) : null;
    await action(async () => {
      const passphrase = values?.get("passphrase") || password;
      let vault;
      msg("Securing your credential. This may take a moment.");
      if (step.stage === "issue") {
        const key = "verity-binding:" + step.offer.reference,
          saved = sessionStorage.getItem(key);
        let generated;
        if (saved) {
          generated = JSON.parse(saved);
          vault = await importVault(
            new File(
              [localStorage.getItem("verity-holder:" + user.id) || ""],
              "credential.json",
            ),
            passphrase,
          );
          if (vault.credential_reference !== step.offer.credential_reference)
            throw Error(
              "Restore the matching credential backup before retrying.",
            );
        } else {
          generated =
            binding.current?.reference === step.offer.reference
              ? await binding.current.proof
              : await prove({
                  operation: "issuance",
                  offer: step.offer,
                  circuit: "credential_binding",
                });
          if (generated.error) {
            binding.current = null;
            throw generated.error;
          }
          vault = generated.vault;
          const encrypted = await exportVault(vault, passphrase);
          localStorage.setItem("verity-holder:" + user.id, encrypted);
          sessionStorage.setItem(
            key,
            JSON.stringify({
              proof: generated.proof,
              public_signals: generated.public_signals,
              generation_duration: generated.generation_duration,
            }),
          );
          downloadVault(encrypted, vault.credential_reference);
          binding.current = null;
        }
        await register({
          token,
          proof: generated.proof,
          public_signals: generated.public_signals,
          circuit_version: step.offer.circuit_version,
          generation_duration: generated.generation_duration,
        });
        setStep({
          stage: "verify",
          credential_reference: vault.credential_reference,
        });
        sessionStorage.removeItem(key);
      } else {
        const file = values?.get("backup");
        const stored = localStorage.getItem("verity-holder:" + user.id);
        if (!file?.size && !stored)
          throw Error(
            "Restore your encrypted credential backup on this device.",
          );
        vault = await importVault(
          file?.size ? file : new File([stored], "credential.json"),
          passphrase,
        );
        if (vault.credential_reference !== step.credential_reference)
          throw Error("Restore the matching encrypted credential backup.");
        if (file?.size)
          localStorage.setItem(
            "verity-holder:" + user.id,
            await exportVault(vault, passphrase),
          );
        if (step.stage === "resume") await register({ token });
      }
      form?.reset();
      msg("Checking your identity securely in this browser...");
      const challengePath = personal ? "/identity/reverify" : "/identity/status/check";
      const request = step.challenge
        ? step
        : (await api.post(challengePath, {
            credential_reference: vault.credential_reference,
          })).data;
      if (!request.challenge) {
        await refresh();
        throw Error(
          request.status?.decision_reason ||
            "Credential confirmation is pending. Retry shortly.",
        );
      }
      let c = request.challenge,
        p = await prove({
          operation: "claim",
          vault,
          challenge: c,
          circuit: c.circuit,
          credentialReference: vault.credential_reference,
        });
      const identity = (
        await api.post("/identity/status/check", proofBody(c, p))
      ).data;
      if (identity.status.account_access_status !== "ALLOWED") {
        if (step.challenge) setStep(null);
        await refresh();
        throw Error(identity.status.decision_reason);
      }
      if (personal) return onComplete();
      c = (await api.post("/integration/holder/challenge", { token })).data;
      p = await prove({
        operation: "claim",
        vault,
        challenge: c,
        circuit: c.circuit,
        credentialReference: c.credential_reference,
      });
      const result = (
        await api.post("/integration/holder/approve", {
          token,
          ...proofBody(c, p),
        })
      ).data;
      if (result.decision !== "ALLOW") throw Error(result.message);
      location.replace(
        context.origin +
          (["sso", "register"].includes(context.event)
            ? "/#verity-complete"
            : "/#verity-legacy"),
      );
    });
  }
  async function register(payload) {
    msg("Registering your credential securely…");
    const selfIssue = personal || context.event !== "sso";
    if (selfIssue) {
      delete payload.token;
      payload.reference = step.offer.reference;
    }
    const { data } = await api.post(
      selfIssue
        ? "/zk/issuance/personal/confirm"
        : "/integration/onboarding/issue",
      payload,
    );
    if (data.status === "Confirmed") return;
    if (!["Prepared", "Pending"].includes(data.status))
      throw Error(
        "The registry did not confirm the credential. Retry verification.",
      );
    msg("Waiting for blockchain confirmation…");
    for (let n = 0; n < 20; n++) {
      await new Promise((resolve) => setTimeout(resolve, 1500));
      const result = await nextStep(false);
      if (result.stage === "verify") return;
      if (result.stage !== "processing") break;
    }
    await prepare(false);
    throw Error("Verification will continue once confirmation is available.");
  }
  if (expired && !codes.length && !busy)
    return (
      <>
        <PublicHeader />
        <main className="formwrap">
          <section className="formcard">
            <div className="featureicon">
              <TimerOff />
            </div>
            <h2>Sign-in request expired</h2>
            <p>Start a fresh sign-in to continue with your existing account.</p>
            {context?.event === "sso" ? (
              <a
                className="button primary"
                href={context.origin + "/#verity-start"}
              >
                Return to {context.application}
              </a>
            ) : (
              <Link className="button primary" to="/workspace/identity-status">
                Continue with VerityID
              </Link>
            )}
          </section>
        </main>
      </>
    );
  return (
    <>
      <PublicHeader />
      <main className="formwrap">
        <section className="formcard verification" aria-busy={busy}>
          <div className="featureicon">
            {busy ? <LoaderCircle className="spin" /> : <PrintIcon />}
          </div>
          <h2>
            {personal
              ? "Identity verification"
              : "Continue to " + (context?.application || "your application")}
          </h2>
          <p>
            {personal
              ? "Your browser will verify your identity and keep your credential private."
              : "Your credential will be verified here before you return to the application."}
          </p>
          {!ready ? (
            <p>Checking sign-in...</p>
          ) : user?.role !== "User" ? (
            <p>
              {user && "Use a personal account to continue. "}
              <Link
                className="button primary"
                to={
                  personal
                    ? "/login"
                    : "/login?returnTo=" + encodeURIComponent(destination)
                }
              >
                Sign in with VerityID
              </Link>{" "}
            </p>
          ) : (
            <>
              {(step?.stage === "confirm" ||
                (!personal && !busy && !step && message)) && (
                <Link to={"/login?returnTo=" + encodeURIComponent(destination)}>
                  Use another account
                </Link>
              )}
              {step?.stage === "confirm" && (
                <>
                  <h3>Confirm your identity details</h3>
                  <dl className="details inset">
                    {Object.entries(step.profile).map(([k, v]) => (
                      <div key={k}>
                        <dt>{label(k)}</dt>
                        <dd>{v}</dd>
                      </div>
                    ))}
                  </dl>
                  <p>
                    These details will be shared with {context?.application} for
                    your account. Shared details alone are not considered fraud.
                  </p>
                  <button
                    className="button primary"
                    disabled={busy}
                    onClick={() => action(() => prepare(true))}
                  >
                    Confirm and continue
                  </button>
                </>
              )}
              {!codes.length && step?.stage === "mfa" && (
                <>
                  {recovery.countdown && <p role="timer">{recovery.countdown}</p>}
                  <h3>
                    {step.mfa_action === "verify"
                      ? "Confirm this sign-in"
                      : "Set up your authenticator"}
                  </h3>
                  {step.mfa_action === "enroll" && !setup && (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        const form = e.currentTarget,
                          password = new FormData(form).get("password");
                        action(async () => {
                          setSetup(
                            (await api.post("/auth/mfa/setup", { password }))
                              .data,
                          );
                          form.reset();
                        });
                      }}
                    >
                      <label>
                        Current VerityID password
                        <input
                          type="password"
                          name="password"
                          required
                          autoComplete="current-password"
                        />
                      </label>
                      <button className="button" disabled={busy}>
                        Set up authenticator
                      </button>
                    </form>
                  )}
                  {setup && (
                    <>
                      <p>
                        Add this setup key to your authenticator app, then enter
                        the six-digit code it generates. Keep the key private.
                      </p>
                      <code style={{ overflowWrap: "anywhere" }}>
                        {setup.secret}
                      </code>
                    </>
                  )}
                  {(step.mfa_action === "verify" || setup) && (
                    <form onSubmit={verifyCode}>
                      <label>
                        {setup
                          ? "Six-digit setup code"
                          : "Authenticator or recovery code"}
                        <input
                          name="code"
                          inputMode={setup ? "numeric" : "text"}
                          pattern={setup ? "[0-9]{6}" : undefined}
                          maxLength={setup ? 6 : 100}
                          required
                          autoComplete="one-time-code"
                        />
                      </label>
                      <button className="button primary" disabled={busy}>
                        Verify and continue
                      </button>
                    </form>
                  )}
                </>
              )}
              {codes.length > 0 && (
                <section>
                  <h3>Save your recovery codes</h3>
                  <p>
                    Keep these one-time codes somewhere safe. You only need them
                    if you lose access to your authenticator.
                  </p>
                  <pre style={{ whiteSpace: "pre-wrap" }}>
                    {codes.join("\n")}
                  </pre>
                  <button className="button" onClick={() => setCodes([])}>
                    I saved these privately
                  </button>
                </section>
              )}
              {!codes.length &&
                !busy &&
                (!password || automatic.current) &&
                ["issue", "verify", "resume"].includes(step?.stage) && (
                  <form onSubmit={finish}>
                    <h3>
                      {step.stage === "issue"
                        ? "Secure your identity credential"
                        : "Unlock your identity credential"}
                    </h3>
                    <p>
                      {step.stage === "issue"
                        ? "Choose a passphrase of at least 12 characters. Save the encrypted backup that downloads automatically."
                        : "Enter the VerityID password used when your credential was issued, or your earlier backup passphrase. This stays in your browser."}
                    </p>
                    <label>
                      Unlock credential
                      <input
                        type="password"
                        name="passphrase"
                        minLength={12}
                        required
                        autoComplete="off"
                      />
                    </label>
                    {step.stage !== "issue" && (
                      <details>
                        <summary>
                          Restore a credential from another device
                        </summary>
                        <input type="file" name="backup" accept=".json" />
                      </details>
                    )}
                    <button
                      className="button primary"
                      disabled={busy || !context}
                    >
                      Continue securely
                    </button>
                  </form>
                )}
            </>
          )}
          {message && <p role="status">{message}</p>}
          {personal && user?.role === "User" && !codes.length && !busy && (
            <Link className="button" to="/workspace" onClick={() => refresh()}>
              Return to dashboard
            </Link>
          )}
          {personal && !busy && message && !step && (
            <Link to="/workspace/identity-status">
              Account status and recovery
            </Link>
          )}
          {user?.role === "User" &&
            !busy &&
            !codes.length &&
            message &&
            ![
              "confirm",
              "mfa",
              "locked",
              "rejected",
              "review",
              "processing",
            ].includes(step?.stage) && (
              <button
                className="button"
                onClick={() => action(() => prepare(false))}
              >
                Retry verification
              </button>
            )}
          {!personal && context && !busy && message && (
            <a className="button" href={context.origin + "/#verity-start"}>
              Return to {context.application}
            </a>
          )}
          {!context && !busy && message && user?.role === "User" && (
            <Link className="button" to="/workspace/identity-status">
              Return to identity status
            </Link>
          )}
        </section>
      </main>
    </>
  );
}
