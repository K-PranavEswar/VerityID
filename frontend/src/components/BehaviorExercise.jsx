import { useRef, useState, useEffect } from "react";
import { problem } from "../services/api";
export default function BehaviorExercise({
  onSave,
  beforeStart,
  minimumKeys = 12,
  minimumClicks = 3,
}) {
  const state = useRef(null),
    [active, setActive] = useState(false),
    [busy, setBusy] = useState(false),
    [message, setMessage] = useState(""),
    [clicks, setClicks] = useState(0);
  function stop() {
    state.current = null;
    setActive(false);
  }
  useEffect(() => {
    const pause = () => {
      if (document.hidden) stop();
    };
    document.addEventListener("visibilitychange", pause);
    window.addEventListener("storage", stop);
    return () => {
      document.removeEventListener("visibilitychange", pause);
      window.removeEventListener("storage", stop);
      state.current = null;
    };
  }, []);
  async function start() {
    setMessage("");
    try {
      if (beforeStart) await beforeStart();
      state.current = {
        start: performance.now(),
        count: 0,
        mean: 0,
        m2: 0,
        holds: 0,
        hold: 0,
        clicks: 0,
        distance: 0,
        moveTime: 0,
        pending: [],
      };
      setClicks(0);
      setActive(true);
    } catch (e) {
      setMessage(problem(e));
    }
  }
  function down(e) {
    const s = state.current;
    if (!s || e.repeat) return;
    const t = performance.now();
    if (s.count) {
      const delta = t - s.last - s.mean;
      s.mean += delta / s.count;
      s.m2 += delta * (t - s.last - s.mean);
    }
    s.count++;
    s.last = t;
    s.pending.push(t);
  }
  function up() {
    const s = state.current;
    if (s?.pending.length) {
      s.hold += performance.now() - s.pending.shift();
      s.holds++;
    }
  }
  function move(e) {
    const s = state.current;
    if (!s) return;
    const t = performance.now();
    if (s.point) {
      s.distance += Math.hypot(e.clientX - s.point.x, e.clientY - s.point.y);
      s.moveTime += t - s.point.time;
    }
    s.point = { x: e.clientX, y: e.clientY, time: t };
  }
  async function finish() {
    const s = state.current;
    if (!s) return;
    if (
      s.count < minimumKeys ||
      s.holds < 3 ||
      s.clicks < minimumClicks ||
      s.distance < 30
    ) {
      setMessage(
        "Type the practice sentence, move the pointer and click each target.",
      );
      return;
    }
    const duration = (performance.now() - s.start) / 1000;
    setBusy(true);
    stop();
    try {
      await onSave({
        typing_speed: (s.count * 60) / duration,
        key_press_duration: s.hold / s.holds,
        key_press_interval: s.mean,
        typing_rhythm_variation: Math.sqrt(Math.max(0, s.m2 / (s.count - 1))),
        mouse_speed: (s.distance * 1000) / Math.max(1, s.moveTime),
        mouse_distance: s.distance,
        click_frequency: s.clicks / duration,
        session_duration: duration,
      });
      setMessage("Exercise saved. Recording has stopped.");
    } catch (e) {
      setMessage(problem(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="panel">
      <h3>Typing and pointer exercise</h3>
      <p>
        Type the practice sentence and click the numbered targets. This exercise
        records timing and movement summaries.
      </p>
      <blockquote>The quiet river flows through the valley.</blockquote>
      {active ? (
        <>
          <label>
            Practice sentence
            <textarea
              data-behavior-safe
              onKeyDown={down}
              onKeyUp={up}
              onBlur={() => {
                if (state.current) state.current.pending = [];
              }}
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <div
            className="pad"
            data-behavior-pointer
            onPointerMove={move}
            onPointerLeave={() => {
              if (state.current) delete state.current.point;
            }}
            style={{
              display: "flex",
              justifyContent: "space-around",
              height: 150,
              alignItems: "center",
            }}
          >
            {[0, 1, 2].map((i) => (
              <button
                type="button"
                key={i}
                className="button"
                disabled={clicks % 3 !== i}
                style={{ alignSelf: i === 1 ? "start" : "end" }}
                onClick={() => {
                  if (state.current) {
                    state.current.clicks++;
                    setClicks(state.current.clicks);
                  }
                }}
              >
                Target {i + 1}
              </button>
            ))}
          </div>
          <div className="actions">
            <button
              type="button"
              disabled={busy}
              className="button primary"
              onClick={finish}
            >
              Finish exercise
            </button>
            <button type="button" className="button" onClick={stop}>
              Discard
            </button>
          </div>
        </>
      ) : (
        <button
          type="button"
          disabled={busy}
          className="button primary"
          onClick={start}
        >
          Start exercise
        </button>
      )}
      {message && <p role="status">{message}</p>}
    </section>
  );
}
