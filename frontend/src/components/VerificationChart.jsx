import { useState } from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  CartesianGrid,
  XAxis,
  YAxis,
  Tooltip,
  PieChart,
  Pie,
  Cell,
} from "recharts";
import { Empty, PanelTitle } from "./Common";
import { instant } from "../utils/format";
import { ChartColumn } from "lucide-react";

const positive = "var(--accent)",
  secondary = "var(--chart-other)";
const axis = {
  axisLine: false,
  tickLine: false,
  tick: { fontSize: 11, fill: "var(--muted)" },
};

export function SignInChart({ rows, limited = false }) {
  const [days, setDays] = useState(7);
  const today = new Date();
  today.setHours(0, 0, 0, 0);
  const series = Array.from({ length: days }, (_, i) => {
    const day = new Date(today);
    day.setDate(day.getDate() + i - days + 1);
    return {
      day: day.toDateString(),
      name: day.toLocaleDateString(
        undefined,
        days === 7 ? { weekday: "short" } : { month: "short", day: "numeric" },
      ),
      Successful: 0,
      Other: 0,
    };
  });
  for (const row of rows) {
    const entry = series.find(
      (d) =>
        d.day === instant(row.timestamp ?? row.login_timestamp).toDateString(),
    );
    if (entry)
      entry[
        (row.result ?? row.login_status) === "Successful"
          ? "Successful"
          : "Other"
      ]++;
  }
  const count = series.reduce((n, d) => n + d.Successful + d.Other, 0);
  return (
    <section className="panel chart-panel">
      <PanelTitle title="Sign-in activity">
        <select
          className="period"
          aria-label="Sign-in date range"
          value={days}
          onChange={(e) => setDays(Number(e.target.value))}
        >
          <option value={7}>Last 7 days</option>
          <option value={30}>Last 30 days</option>
        </select>
      </PanelTitle>
      {count ? (
        <>
          <div className="chart-key">
            <span>
              <i style={{ background: positive }} />
              Successful
            </span>
            <span>
              <i style={{ background: secondary }} />
              Other attempts
            </span>
          </div>
          <div className="plot">
            <ResponsiveContainer width="100%" height="100%" minWidth={0}>
              <BarChart
                data={series}
                margin={{ top: 12, left: -32, right: 4, bottom: 0 }}
              >
                <CartesianGrid
                  vertical={false}
                  stroke="var(--line)"
                  strokeDasharray="3 4"
                />
                <XAxis
                  dataKey="name"
                  {...axis}
                  tickMargin={10}
                  minTickGap={18}
                  interval={days === 7 ? 0 : "preserveStartEnd"}
                />
                <YAxis
                  {...axis}
                  allowDecimals={false}
                  tickMargin={7}
                  width={55}
                />
                <Tooltip
                  cursor={{ fill: "var(--soft)" }}
                  labelFormatter={(_, p) => p?.[0]?.payload?.day}
                  contentStyle={{
                    background: "var(--panel)",
                    border: "1px solid var(--line)",
                    borderRadius: 9,
                    fontSize: 12,
                  }}
                  itemStyle={{ color: "var(--ink)" }}
                />
                <Bar
                  stackId="count"
                  dataKey="Successful"
                  maxBarSize={32}
                  radius={[4, 4, 0, 0]}
                  fill={positive}
                  isAnimationActive={false}
                />
                <Bar
                  stackId="count"
                  dataKey="Other"
                  maxBarSize={32}
                  radius={[4, 4, 0, 0]}
                  fill={secondary}
                  isAnimationActive={false}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <small>
            {count} recorded {count === 1 ? "attempt" : "attempts"} in this
            period
            {limited && rows.length === 100 ? " · Latest 100 records" : ""}
          </small>
        </>
      ) : (
        <Empty icon={ChartColumn}>
          No sign-ins recorded in the last {days} days.
        </Empty>
      )}
    </section>
  );
}
export default function VerificationChart({ stats }) {
  const data = ["Verified", "Pending", "Rejected"].map((name, i) => ({
    name,
    value: stats[name],
    shade: [positive, "#c2a36b", "#b66e58"][i],
  }));
  return (
    <section className="panel">
      <PanelTitle
        title="Identity verification"
        to="/workspace/verification"
        action="Review"
      />
      {stats["Registered users"] ? (
        <div className="donut">
          <div className="verification-donut">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={data}
                  dataKey="value"
                  innerRadius="76%"
                  outerRadius="98%"
                  stroke="var(--panel)"
                  strokeWidth={2}
                  startAngle={90}
                  endAngle={-270}
                  isAnimationActive={false}
                >
                  {data.map((r) => (
                    <Cell key={r.name} fill={r.shade} />
                  ))}
                </Pie>
              </PieChart>
            </ResponsiveContainer>
            <div>
              <strong>{stats["Registered users"]}</strong>
              <small>Users</small>
            </div>
          </div>
          <div className="key-list">
            {data.map((r) => (
              <div key={r.name}>
                <i style={{ background: r.shade }} />
                {r.name}
                <strong>{r.value}</strong>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <Empty>No identities submitted yet.</Empty>
      )}
    </section>
  );
}
