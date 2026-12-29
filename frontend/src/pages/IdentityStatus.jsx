import { useEffect } from "react";
import { Link } from "react-router-dom";
import { Details } from "../components/Data";
import { useSession } from "../context/Session";

export default function IdentityStatus() {
  const { user, refresh } = useSession();
  // /users/me includes the live identity summary used by the workspace guard.
  useEffect(() => {
    refresh();
  }, [refresh]);
  const approved = user.verification_status === "Verified";
  return (
    <>
      <section className="panel">
        <h3>
          {!approved
            ? "Waiting for identity approval"
            : user.session_identity_allowed
              ? "Identity verified for this session"
              : "Identity verification required"}
        </h3>
        <p>{user.decision_reason}</p>
        <Details
          data={user}
          keys={[
            "identity_verification_status",
            "account_access_status",
            "session_valid_until",
          ]}
        />
        <div className="actions">
          <button className="button" onClick={refresh}>
            Refresh status
          </button>
          {user.session_status === "Restricted" ? (
            <Link className="button primary" to="/workspace/security-center">
              Complete authentication
            </Link>
          ) : approved && (
            <Link className="button primary" to="/workspace/verify">
              Re-verify identity
            </Link>
          )}
          <Link className="button" to="/workspace/notifications">
            Notifications
          </Link>
        </div>
      </section>
      <section className="panel">
        <h3>Last recorded check</h3>
        <Details
          data={user}
          keys={["blockchain_status", "zkp_result", "last_verified_at"]}
        />
      </section>
    </>
  );
}
