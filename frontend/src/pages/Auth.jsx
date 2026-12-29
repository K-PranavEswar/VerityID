import Fingerprint from "../components/Fingerprint";
import Connect from "./Connect";
import { useState, useRef } from "react";
import { Link, useNavigate, useLocation } from "react-router-dom";
import {
  ArrowRight,
  ShieldCheck,
  ScanFace,
  UserRoundPlus,
  LoaderCircle,
} from "lucide-react";
import { PublicHeader, Footer } from "../components/Common";
import { api, problem } from "../services/api";
import { useSession } from "../context/Session";
import LoginChallenge from "../components/LoginChallenge";
import { useRecoveryLock } from "../hooks/useRecoveryLock";
const registration = [
  ["full_name", "Full name", "text", { minLength: 2, maxLength: 100 }],
  ["email", "Email address", "email"],
  [
    "phone",
    "Indian mobile number",
    "tel",
    { pattern: "[6-9][0-9]{9}", placeholder: "10-digit mobile number" },
  ],
  [
    "date_of_birth",
    "Date of birth",
    "date",
    {
      min: "1900-01-01",
      max: new Date(Date.now() - 86400000).toISOString().slice(0, 10),
    },
  ],
  ["address", "Fictional address", "text", { minLength: 5, maxLength: 300 }],
  [
    "demo_identity_number",
    "Demo identity number",
    "text",
    { pattern: "DEMO-[A-Z0-9]{6,16}", placeholder: "DEMO-ABC123" },
  ],
  [
    "password",
    "Password",
    "password",
    {
      minLength: 12,
      maxLength: 128,
      pattern: "(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9]).{12,128}",
    },
  ],
  ["confirm_password", "Confirm password", "password"],
];
export default function Auth({ mode }) {
  const register = mode === "register",
    admin = mode === "admin",
    nav = useNavigate(),
    location = useLocation(),
    { setUser } = useSession();
  const password = useRef(null);
  const submitting = useRef(false);
  const recovery = useRecoveryLock("verity-recovery-deadline:" + mode);
  const [protect, setProtect] = useState(false);
  const [error, setError] = useState(""),
    [challenge, setChallenge] = useState(null),
    [busy, setBusy] = useState(false);
  const requestedReturn = new URLSearchParams(location.search).get("returnTo");
  const returnTo =
    !admin && /^\/connect#[\w-]{32,128}$/.test(requestedReturn)
      ? requestedReturn
      : null;
  function accept(user) {
    if (user.role !== (admin ? "Admin" : "User")) {
      password.current = null;
      setChallenge(null);
      setError("Sign in through the correct account portal.");
      return;
    }
    setUser(user);
    recovery.start();
    // Only registration and explicit application requests start credential work.
    if ((register || returnTo) && user.verification_status === "Verified") {
      setProtect(true);
      return;
    }
    password.current = null;
    nav(returnTo || "/workspace", { replace: true });
  }
  if (protect)
    return (
      <Connect
        personal={register}
        password={password.current}
        requestToken={returnTo?.split("#")[1]}
        onComplete={async () => {
          password.current = null;
          await api.post("/auth/logout");
          setUser(null);
          nav("/login?registered=1", {
            replace: true,
            state: { registered: true },
          });
        }}
      />
    );
  async function submit(e) {
    e.preventDefault();
    if (submitting.current) return;
    setError("");
    const data = Object.fromEntries(new FormData(e.target));
    if (register && data.password !== data.confirm_password) {
      setError("Passwords must match.");
      return;
    }
    submitting.current = true;
    setBusy(true);
    try {
      if (register) {
        const created = (await api.post("/auth/register", data)).data;
        if (created.verification_status !== "Verified") {
          nav("/login?review=1", { replace: true, state: { review: true } });
          return;
        }
      }
      if (register || returnTo) password.current = data.password;
      if (admin) {
        const identifier = data.identifier.trim();
        delete data.identifier;
        data[identifier.includes("@") ? "email" : "username"] = identifier;
      }
      const r = await api.post("/auth/login", {
        ...(register ? { email: data.email, password: data.password } : data),
        portal: admin ? "Admin" : "User",
      });
      // The server replaced any previous session with a login challenge.
      setUser(null);
      recovery.start(r.data.recovery_retry_after);
      if (r.data.behavior_required || r.data.mfa_required) setChallenge(r.data);
      else {
        const result = (await api.post("/auth/challenge/verify", {})).data;
        if (result.challenge_required) setChallenge(result);
        else {
          accept(result);
        }
      }
    } catch (e) {
      password.current = null;
      setError(problem(e));
    } finally {
      submitting.current = false;
      setBusy(false);
    }
  }
  const fields = register
    ? registration
    : [
        admin
          ? ["identifier", "Username or email", "text", { maxLength: 254 }]
          : registration[1],
        ["password", "Password", "password"],
      ];
  return (
    <>
      <PublicHeader />
      <main
        className={
          "wide auth-page " + (register && !challenge ? "enroll-page" : "")
        }
      >
        <section
          className={"formcard " + (register && !challenge ? "larger" : "")}
        >
          <span className="featureicon">
            {admin ? (
              <ShieldCheck />
            ) : register ? (
              <UserRoundPlus />
            ) : (
              <ScanFace />
            )}
          </span>
          <h2>
            {challenge
              ? "Verify your sign-in"
              : register
                ? "Create an account"
                : admin
                  ? "Administrator login"
                  : "Welcome back"}
          </h2>
          {!challenge && (
            <p>
              {register
                ? "Use fictional details for this demonstration. After approval, you’ll set up an authenticator and receive an encrypted credential backup."
                : admin
                  ? "Sign in with your administrator account and second factor."
                  : "Sign in to your VerityID account."}
            </p>
          )}
          {!register && location.state?.registered && (
            <div className="success">
              Registration successful. Your credential is verified. Sign in to
              continue.
            </div>
          )}
          {!register && location.state?.review && (
            <p role="status">
              Your identity needs review before a credential can be issued. Sign
              in to check its status.
            </p>
          )}
          {recovery.countdown && <p role="timer">{recovery.countdown}</p>}
          {challenge ? (
            <LoginChallenge
              initial={challenge}
              onSuccess={accept}
              recovery={recovery}
              onExpired={() => {
                password.current = null;
                setChallenge(null);
                setError("Your sign-in challenge expired. Sign in again to continue.");
              }}
            />
          ) : (
            <form onSubmit={submit}>
              <div className={register ? "formgrid" : ""}>
                {fields.map(([name, label, type, props]) => (
                  <label key={name}>
                    {label}
                    <input
                      name={name}
                      required
                      placeholder={
                        name === "email"
                          ? "you@example.com"
                          : name === "identifier"
                            ? "Username or email"
                            : type === "password"
                              ? name === "confirm_password"
                                ? "Repeat password"
                                : "Enter password"
                              : undefined
                      }
                      type={type}
                      {...props}
                      autoComplete={
                        type === "password"
                          ? register
                            ? "new-password"
                            : "current-password"
                          : name === "identifier"
                            ? "username"
                            : name === "email"
                              ? "email"
                              : "off"
                      }
                    />
                  </label>
                ))}
              </div>
              {register && (
                <small className="field-hint">
                  Use 12–128 characters with uppercase, lowercase and a number.
                  For the identity number, use DEMO- followed by 6–16 uppercase
                  letters or digits.
                </small>
              )}
              {error && (
                <p role="alert" className="error">
                  {error}
                </p>
              )}
              <button className="button primary full" disabled={busy}>
                {busy
                  ? "Please wait…"
                  : register
                    ? "Create account"
                    : "Sign in"}
                {busy ? (
                  <LoaderCircle className="spin" size={16} />
                ) : (
                  <ArrowRight size={16} />
                )}
              </button>
            </form>
          )}
          <Link
            className="textlink auth-link"
            to={
              (register ? "/login" : admin ? "/login" : "/register") +
              (returnTo
                ? "?returnTo=" + encodeURIComponent(returnTo)
                : "")
            }
          >
            {register
              ? "Already registered? Sign in"
              : admin
                ? "Go to user login"
                : "Create an account"}
          </Link>
        </section>
        <div className="auth-art">
          <Fingerprint />
        </div>
      </main>
      <Footer />
    </>
  );
}
