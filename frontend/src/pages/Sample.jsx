import { useRef, useState, useEffect } from "react";
import { api, problem } from "../services/api";
import { useSession } from "../context/Session";
import { Link } from "react-router-dom";

export default function Sample() {
  const { user } = useSession(),
    r = useRef(null),
    [active, setActive] = useState(false),
    [busy, setBusy] = useState(false),
    [message, msg] = useState("");
  function stop() {
    r.current = null;
    setActive(false);
  }
  useEffect(() => {
    function visibility() {
      if (document.hidden) stop();
    }
    document.addEventListener("visibilitychange", visibility);
    window.addEventListener("blur", stop);
    window.addEventListener("storage", stop);
    return () => {
      r.current = null;
      document.removeEventListener("visibilitychange", visibility);
      window.removeEventListener("blur", stop);
      window.removeEventListener("storage", stop);
    };
  }, []);
  if (!user.behavioral_consent)
    return (
      <div className="panel">
        Enable behavioral collection in{" "}
        <Link className="textlink" to="/workspace/settings">
          Settings
        </Link>{" "}
        to start a sample.
      </div>
    );
  async function start() {
    try {
      if (!(await api.get("/users/me")).data.behavioral_consent) {
        msg("Consent is required.");
        return;
      }
      r.current = {
        start: performance.now(),
        count: 0,
        holds: 0,
        hold: 0,
        mean: 0,
        m2: 0,
        dist: 0,
        moveTime: 0,
        clicks: 0,
      };
      setActive(true);
      msg("");
    } catch (e) {
      msg(problem(e));
    }
  }
  function down(e) {
    const s = r.current;
    if (!s || e.repeat) return;
    const t = performance.now();
    if (s.count) {
      const interval = t - s.last,
        delta = interval - s.mean;
      s.mean += delta / s.count;
      s.m2 += delta * (interval - s.mean);
    }
    s.count++;
    s.last = t;
    s.pending ??= [];
    s.pending.push(t);
  }
  function up() {
    const s = r.current;
    if (s?.pending?.length) {
      s.hold += performance.now() - s.pending.shift();
      s.holds++;
    }
  }
  function move(e) {
    const s = r.current;
    if (!s) return;
    const t = performance.now();
    if (s.point) {
      s.dist += Math.hypot(e.clientX - s.point.x, e.clientY - s.point.y);
      s.moveTime += t - s.point.t;
    }
    s.point = { x: e.clientX, y: e.clientY, t };
  }
  async function save() {
    const s = r.current;
    if (!s) return;
    if (s.count < 3 || !s.holds || !s.dist || !s.clicks) {
      msg(
        "Type at least three letters, move the pointer and click inside the interaction area.",
      );
      return;
    }
    const seconds = (performance.now() - s.start) / 1000;
    stop();
    setBusy(true);
    try {
      await api.post("/behavior", {
        typing_speed: (s.count * 60) / seconds,
        key_press_duration: s.hold / s.holds,
        key_press_interval: s.mean,
        typing_rhythm_variation: Math.sqrt(Math.max(0, s.m2 / (s.count - 1))),
        mouse_speed: (s.dist * 1000) / Math.max(s.moveTime, 1),
        mouse_distance: s.dist,
        click_frequency: s.clicks / seconds,
        session_duration: seconds,
      });
      msg("Sample saved. Recording has stopped.");
    } catch (e) {
      msg(problem(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel">
      <h3>Typing and pointer sample</h3>
      <p>
        Start a sample, type the practice phrase, then move and click inside the
        interaction area. Only numerical summaries are submitted.
      </p>
      <blockquote>The quiet river flows through the valley.</blockquote>
      {active ? (
        <>
          <label>
            Practice phrase
            <textarea
              autoFocus
              onKeyDown={down}
              onKeyUp={up}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <div
            className="pad"
            onPointerMove={move}
            onPointerLeave={() => {
              if (r.current) delete r.current.point;
            }}
            onClick={() => {
              if (r.current) r.current.clicks++;
            }}
          >
            Move and click here
          </div>
          <div className="actions">
            <button className="button primary" onClick={save}>
              Finish and save
            </button>
            <button className="button" onClick={stop}>
              Discard
            </button>
          </div>
        </>
      ) : (
        <button disabled={busy} className="button primary" onClick={start}>
          {busy ? "Saving…" : "Start sample"}
        </button>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
