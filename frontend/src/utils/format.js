const aliases = {
  zkp_result: "ZKP result",
  zkp_checked_at: "ZKP checked",
  session_valid_until: "Identity check valid until",
  ip_address: "IP address",
  credential_reference: "Credential ID",
  issuer_address: "Issuer address",
  issuance_transaction_hash: "Issuance transaction",
  current_blockchain_status: "Blockchain status",
  session_seconds: "Duration",
  timestamp: "Date and time",
  login_timestamp: "Sign-in time",
  verification_status: "Verification",
  risk_level: "Risk",
  user_id: "User ID",
  alert_source: "Source",
  session_duration: "Duration (s)",
  typing_speed: "Typing (keys/min)",
  key_press_duration: "Key press (ms)",
  key_press_interval: "Interval (ms)",
  typing_rhythm_variation: "Rhythm variation (ms)",
  mouse_speed: "Pointer (px/s)",
  mouse_distance: "Distance (px)",
  click_frequency: "Clicks/s",
  is_read: "Read",
  active: "Enabled",
};
export const label = (s) =>
  aliases[s] ||
  s
    .replaceAll("_", " ")
    .replace(/^./, (c) => c.toUpperCase())
    .replace(/\bid\b/gi, "ID")
    .replace(/\b(zkp|ip|url|mfa|api)\b/gi, (m) => m.toUpperCase());
export function instant(value) {
  return new Date(/(Z|[+-]\d{2}:\d{2})$/i.test(value) ? value : value + "Z");
}
export function dateText(value, format = "both") {
  if (!value) return "—";
  const time = instant(value);
  if (!Number.isFinite(+time)) return String(value);
  return time.toLocaleString(undefined, {
    ...(format !== "time"
      ? { day: "numeric", month: "short", year: "numeric" }
      : {}),
    ...(format !== "date" ? { hour: "numeric", minute: "2-digit" } : {}),
  });
}
export function display(key, value) {
  if (value == null || value === "") return "—";
  if (typeof value === "boolean") return value ? "Yes" : "No";
  if (key === "session_seconds")
    return value >= 3600
      ? Math.floor(value / 3600) + "h " + Math.floor((value % 3600) / 60) + "m"
      : value >= 60
        ? Math.floor(value / 60) + "m " + (value % 60) + "s"
        : value + "s";
  if (typeof value === "number")
    return Number.isInteger(value) ? value : value.toFixed(2);
  if (/(_at|timestamp|_seen|_until)$/.test(key)) return dateText(value);
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}
