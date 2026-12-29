import { useRecords } from "../hooks/useRecords";
import { Badge, Empty, Failure, Loading } from "./Common";
import { label, display } from "../utils/format";

export function Resource({ path, children }) {
  const { data, error, reload } = useRecords(path);
  if (error) return <Failure message={error} retry={reload} />;
  if (data === undefined) return <Loading />;
  return children(data, reload);
}
function Value({ name, value }) {
  if (name === "active" && typeof value === "boolean")
    return <Badge>{value ? "Enabled" : "Disabled"}</Badge>;
  if (
    value &&
    /^(effective_access_status|identity_access_status|identity_verification_status|authentication_status|identity_fraud_risk|behavioral_session_risk|verification_status|credential_status|account_status|login_status|risk_level|status|transaction_status|decision|delivery|zkp_result|current_blockchain_status|blockchain_status|account_access_status)$/.test(
      name,
    )
  )
    return <Badge>{value}</Badge>;
  return display(name, value);
}
export function Table({
  rows,
  columns,
  action,
  empty = "No records to display.",
}) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  const keys = columns || Object.keys(rows[0]).filter((k) => k !== "id");
  return (
    <div
      className="tablescroll"
      role="region"
      aria-label="Records"
      tabIndex={0}
    >
      <table>
        <thead>
          <tr>
            {keys.map((k) => (
              <th scope="col" key={k}>
                {label(k)}
              </th>
            ))}
            {action && (
              <th scope="col" className="row-action">
                Action
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={r.id ?? i}>
              {keys.map((k) => (
                <td data-field={k} key={k}>
                  <span
                    className="field-label"
                    aria-hidden="true"
                    data-label={label(k)}
                  />
                  <div>
                    <Value name={k} value={r[k]} />
                  </div>
                </td>
              ))}
              {action && <td className="row-action">{action(r)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
export function Details({ data, keys }) {
  return (
    <dl className="details">
      {keys.map((k) => (
        <div key={k} data-field={k}>
          <dt>{label(k)}</dt>
          <dd>
            <Value name={k} value={data[k]} />
          </dd>
        </div>
      ))}
    </dl>
  );
}
