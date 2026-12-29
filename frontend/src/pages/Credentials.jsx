import { useState } from "react";
import { ShieldCheck, Copy } from "lucide-react";
import { Resource, Table, Details } from "../components/Data";
import { api, problem } from "../services/api";
export default function Credentials() {
  const [version, bump] = useState(0),
    [selected, select] = useState(null),
    [message, msg] = useState("");
  return (
    <>
      <p>
        A blockchain credential records identity approval and its current
        validity. A valid status does not prove who is presenting it.
      </p>
      {message && <p role="status">{message}</p>}
      <Resource key={version} path="/credentials/me">
        {(rows) =>
          rows.length ? (
            rows.map((c) => (
              <section className="panel" key={c.id} style={{ maxWidth: 900 }}>
                <div className="actions">
                  <ShieldCheck size={28} />
                  <h3>VerityID digital credential</h3>
                </div>
                <p>
                  <strong>{c.verification_status}</strong>
                </p>
                <Details
                  data={c}
                  keys={[
                    "credential_reference",
                    "current_blockchain_status",
                    "issuer_address",
                    "issued_at",
                    "expires_at",
                    "issuance_transaction_hash",
                  ]}
                />
                <div className="actions">
                  <button className="button" onClick={() => select(c)}>
                    View credential
                  </button>
                  <button className="button" onClick={() => bump((v) => v + 1)}>
                    Check credential status
                  </button>
                  <button
                    className="button"
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(
                          c.credential_reference,
                        );
                        msg("Credential reference copied.");
                      } catch {
                        msg(
                          "Copy is unavailable in this browser. Select the reference above.",
                        );
                      }
                    }}
                  >
                    <Copy size={14} /> Copy reference
                  </button>
                  <button className="button" onClick={() => select(c)}>
                    View credential history
                  </button>
                </div>
                {c.verification_status === "Verification Unavailable" && (
                  <p>
                    Current blockchain status could not be verified. The saved
                    status is not proof of validity.
                  </p>
                )}
              </section>
            ))
          ) : (
            <section className="panel">
              <h3>No credential issued</h3>
              <p>
                An administrator can issue a credential after approving your
                identity and completing additional authentication. Pending
                issuance appears after it has been submitted.
              </p>
            </section>
          )
        }
      </Resource>
      {selected && (
        <section className="panel">
          <h3>Credential history</h3>
          <Details
            data={selected}
            keys={[
              "credential_reference",
              "blockchain_network",
              "contract_address",
              "last_synced_at",
            ]}
          />
          <Resource path={"/credentials/" + selected.id + "/history"}>
            {(rows) => <Table rows={rows} />}
          </Resource>
          <button className="button" onClick={() => select(null)}>
            Close details
          </button>
        </section>
      )}
    </>
  );
}
