import { useState } from "react";
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  CartesianGrid,
} from "recharts";
import { Resource } from "../../components/Data";
export default function Profiles() {
  const [query, setQuery] = useState(""),
    [user, setUser] = useState("");
  return (
    <>
      <form
        className="filters"
        onSubmit={(e) => {
          e.preventDefault();
          setUser(query.trim().toUpperCase());
        }}
      >
        <input
          placeholder="User ID (blank for all sessions)"
          aria-label="Profile user ID"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
        />
        <button className="smallbutton">View profile</button>
      </form>
      <Resource
        path={
          "/datasets/behavioral-profile?user_id=" + encodeURIComponent(user)
        }
      >
        {(d) => (
          <>
            <p>
              {d.sessions.toLocaleString()} synthetic sessions ·{" "}
              {d.user_id || "All users"}
            </p>
            <div className="labcharts">
              {[
                ["Typing speed (presses/min)", d.histograms.typing_speed],
                ["Key press duration (ms)", d.histograms.key_press_duration],
                ["Mouse speed (px/s)", d.histograms.mouse_speed],
                [
                  "Simulated session labels",
                  [
                    { range: "Normal", sessions: d.normal },
                    { range: "Suspicious", sessions: d.suspicious },
                  ],
                ],
              ].map(([title, bins]) => (
                <section className="panel" key={title}>
                  <h3>{title}</h3>
                  <ResponsiveContainer width="100%" height={200}>
                    <BarChart data={bins}>
                      <CartesianGrid vertical={false} stroke="var(--line)" />
                      <XAxis dataKey="range" fontSize={10} minTickGap={15} />
                      <YAxis width={40} fontSize={11} />
                      <Tooltip
                        contentStyle={{
                          background: "var(--panel)",
                          color: "var(--ink)",
                        }}
                      />
                      <Bar dataKey="sessions" fill="var(--accent)" />
                    </BarChart>
                  </ResponsiveContainer>
                </section>
              ))}
            </div>
            <p>
              Mean pointer speed {d.mean_mouse_speed} px/s · Mean pointer
              distance {d.mean_mouse_distance} px
            </p>
          </>
        )}
      </Resource>
    </>
  );
}
