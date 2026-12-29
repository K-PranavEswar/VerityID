import { useState } from "react";
import { Link } from "react-router-dom";
import { useSession } from "../context/Session";
import { Theme } from "../components/Common";
import { api, problem } from "../services/api";
import {
  KeyRound,
  Monitor,
  History,
  ShieldCheck,
  ScanFace,
  Bell,
  ClipboardCheck,
  LockKeyhole,
  ScrollText,
  Database,
  Network,
  Activity,
  Fingerprint,
  ChevronRight,
} from "lucide-react";
function SettingLink({ to, icon: Icon, children }) {
  return (
    <Link to={"/workspace/" + to} className="setting-link">
      <Icon size={17} />
      <span>{children}</span>
      <ChevronRight size={15} />
    </Link>
  );
}

export default function Settings() {
  const { user, refresh } = useSession(),
    [busy, setBusy] = useState(false),
    [error, msg] = useState("");
  async function toggle() {
    setBusy(true);
    try {
      await api.put("/behavior/consent", {
        enabled: !user.behavioral_consent,
      });
      await refresh();
      msg("Preference saved.");
    } catch (e) {
      msg(problem(e));
    } finally {
      setBusy(false);
    }
  }
  const admin = user.role === "Admin";
  return (
    <div className="settings-grid">
      <div>
        <section className="panel">
          <h3>Account security</h3>
          <SettingLink icon={KeyRound} to="security-center">
            Authenticator and recovery
          </SettingLink>
          {(admin || user.session_identity_allowed) && (
            <>
              <SettingLink icon={Monitor} to="devices">
                Devices
              </SettingLink>
              <SettingLink icon={History} to="activity">
                Login history
              </SettingLink>
            </>
          )}
          {admin ? (
            <SettingLink icon={Activity} to="behavior">
              Behavioral data
            </SettingLink>
          ) : (
            <>
              <SettingLink icon={ShieldCheck} to="identity-status">
                Identity verification
              </SettingLink>
              {user.session_identity_allowed && (
                <SettingLink icon={ScanFace} to="identity">
                  My identity
                </SettingLink>
              )}
              <SettingLink icon={Bell} to="notifications">
                Notifications
              </SettingLink>
            </>
          )}
        </section>
        <section className="panel row">
          <div>
            <h3>Appearance</h3>
            <p>Switch between light and dark mode.</p>
          </div>
          <Theme />
        </section>
      </div>
      <div>
        {admin ? (
          <section className="panel">
            <h3>Administration</h3>
            <SettingLink icon={ClipboardCheck} to="verification">
              Identity reviews
            </SettingLink>
            <SettingLink icon={LockKeyhole} to="identity-status-management">
              Access restrictions
            </SettingLink>
            <SettingLink icon={ScrollText} to="audit">
              Audit history
            </SettingLink>
            {user.developer_tools ? (
              <details>
                <summary>Developer settings</summary>
                <SettingLink icon={Database} to="data-lab">
                  Datasets
                </SettingLink>
                <SettingLink icon={Network} to="fraud-detection">
                  Identity models
                </SettingLink>
                <SettingLink icon={Activity} to="takeover-detection">
                  Behavior models
                </SettingLink>
                <SettingLink icon={Fingerprint} to="zk-management">
                  Cryptographic configuration
                </SettingLink>
              </details>
            ) : (
              <p>Developer tools are disabled on this server.</p>
            )}
          </section>
        ) : (
          <section className="panel">
            <h3>Behavioral data consent</h3>
            <p>
              The optional interaction test measures typing timing, pointer
              speed, clicks and duration. Each saved sample is linked to your
              sign-in and device. Withdrawal stops new samples. Previously saved
              summaries remain available for review.
            </p>
            <p>
              Collection is{" "}
              <b>{user.behavioral_consent ? "enabled" : "disabled"}</b>.
            </p>
            <div className="actions">
              <button className="button" disabled={busy} onClick={toggle}>
                {user.behavioral_consent
                  ? "Withdraw consent"
                  : "I consent to collection"}
              </button>
              {user.behavioral_consent && user.session_identity_allowed && (
                <Link className="button primary" to="/workspace/sample">
                  Open interaction test
                </Link>
              )}
            </div>
            {error && <p role="status">{error}</p>}
          </section>
        )}
      </div>
    </div>
  );
}
