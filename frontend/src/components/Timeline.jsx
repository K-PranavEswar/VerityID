import {
  Clock3,
  Monitor,
  ShieldCheck,
  BrainCircuit,
  Activity,
  KeyRound,
  ChevronDown,
  ShieldAlert,
} from "lucide-react";
import { Badge, Empty } from "./Common";
import { dateText, display } from "../utils/format";
function icon(type) {
  if (type === "Sign in") return Monitor;
  if (type === "ZKP") return ShieldCheck;
  if (["Isolation Forest", "GraphSAGE"].includes(type)) return BrainCircuit;
  if (["Login", "Register", "Sso"].includes(type)) return KeyRound;
  return Activity;
}
export function Timeline({ rows, compact = false }) {
  if (!rows.length)
    return <Empty icon={Clock3}>No activity recorded yet.</Empty>;
  let last = "";
  return (
    <div className={"timeline " + (compact ? "short" : "")}>
      {rows.map((row) => {
        const date = row.timestamp ?? row.login_timestamp,
          day = dateText(date, "date"),
          first = day !== last;
        last = day;
        const type = row.activity || "Sign in",
          Icon = icon(type),
          result = row.result ?? row.login_status;
        const title =
          !compact && row.application ? type + " · " + row.application : type;
        const info = [row.browser, row.operating_system]
          .filter(Boolean)
          .join(" on ");
        const preview = type === "Sign in" ? info : result;
        const content = (
          <>
            <span className="timeline-icon">
              <Icon size={17} />
            </span>
            <span className="timeline-info">
              <strong>{title}</strong>
              <span title={preview}>{preview}</span>
            </span>
            {type === "Sign in" ? (
              <Badge>{result}</Badge>
            ) : row.risk_level && row.risk_level !== "Not scored" ? (
              <Badge>{row.risk_level}</Badge>
            ) : null}
            <time>
              {compact && <span>{dateText(date, "date")}</span>}
              {dateText(date, "time")}
            </time>
            {!compact && <ChevronDown size={15} />}
          </>
        );
        return (
          <div key={row.id}>
            {!compact && first && <h4>{day}</h4>}
            {compact ? (
              <div className="event">{content}</div>
            ) : (
              <details className="event-details">
                <summary className="event">{content}</summary>
                <div className="event-data">
                  <div>
                    <small>Result</small>
                    <span>{result || "—"}</span>
                  </div>
                  <div>
                    <small>Risk</small>
                    <span>{row.risk_level || "Not scored"}</span>
                  </div>
                  <div>
                    <small>Device</small>
                    <span>{row.device || row.device_identifier || "—"}</span>
                  </div>
                  <div>
                    <small>IP address</small>
                    <span>{row.ip_address || "—"}</span>
                  </div>
                  {info && (
                    <div>
                      <small>Browser and system</small>
                      <span>{info}</span>
                    </div>
                  )}
                  {row.session_seconds != null && (
                    <div>
                      <small>Duration</small>
                      {display("session_seconds", row.session_seconds)}
                    </div>
                  )}
                </div>
              </details>
            )}
          </div>
        );
      })}
    </div>
  );
}
export function Findings({ rows }) {
  if (!rows.length)
    return <Empty icon={ShieldCheck}>No suspicious activities recorded.</Empty>;
  return (
    <div className="findings">
      {rows.map((a) => (
        <article key={a.id}>
          <span className="timeline-icon">
            <ShieldAlert size={18} />
          </span>
          <div>
            <div className="actions">
              <strong>{a.alert_type ?? "User " + a.user_id}</strong>
              <Badge>{a.risk_level}</Badge>
            </div>
            <p>{a.description}</p>
            <small>
              {[
                a.user_id != null ? "Alert #" + a.id : null,
                a.application,
                a.alert_source,
                a.status,
              ]
                .filter(Boolean)
                .join(" · ")}
            </small>
          </div>
          <time>{dateText(a.created_at)}</time>
        </article>
      ))}
    </div>
  );
}
