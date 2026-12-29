"use strict";
// Numerical summaries only. No characters, key codes, text, or movement paths are retained.
(() => {
  let enabled = false,
    start = performance.now(),
    down = null,
    lastKey = null,
    lastPoint = null,
    keys = 0,
    clicks = 0,
    distance = 0,
    durations = [],
    intervals = [];
  const reset = () => {
    start = performance.now();
    down = lastKey = lastPoint = null;
    keys = clicks = distance = 0;
    durations = [];
    intervals = [];
  };
  const loginEnabled = () =>
    document.getElementById("login-consent").checked &&
    !document.getElementById("login-privacy").hidden &&
    !document.getElementById("auth").hidden;
  document.getElementById("login-consent").addEventListener("change", reset);
  const permitted = (target) =>
    (loginEnabled() && !document.hidden && target?.id === "login") ||
    (enabled &&
      !document.hidden &&
      !document.getElementById("app").hidden &&
      target?.id === "post-body");
  document.addEventListener("keydown", (e) => {
    if (!permitted(e.target) || e.repeat) return;
    const t = performance.now();
    if (lastKey !== null) intervals.push(Math.min(5000, t - lastKey));
    lastKey = down = t;
    keys++;
  });
  document.addEventListener("keyup", (e) => {
    if (!permitted(e.target) || down === null) return;
    durations.push(Math.min(5000, performance.now() - down));
    down = null;
  });
  document.addEventListener("mousemove", (e) => {
    if (
      document.hidden ||
      (!loginEnabled() && (!enabled || document.getElementById("app").hidden))
    )
      return;
    if (lastPoint)
      distance += Math.hypot(
        e.clientX - lastPoint[0],
        e.clientY - lastPoint[1],
      );
    lastPoint = [e.clientX, e.clientY];
  });
  document.addEventListener("click", () => {
    if (loginEnabled() || (enabled && !document.getElementById("app").hidden))
      clicks++;
  });
  document.addEventListener("visibilitychange", reset);
  const consent = document.getElementById("behavior-consent");
  consent.addEventListener("change", async () => {
    enabled = false;
    reset();
    if (state.user && state.mode === "api" && !state.restricted) {
      consent.disabled = true;
      try {
        const result = await api("behavior/sample", {
          consent: consent.checked,
        });
        if (result.decision !== "ALLOW") return restrict(result.message);
        enabled = consent.checked;
      } catch (error) {
        consent.checked = false;
        handleError(error);
      } finally {
        consent.disabled = state.restricted;
      }
    }
  });
  function measure(duration) {
    const mean = (values) =>
      values.length ? values.reduce((a, b) => a + b, 0) / values.length : 0;
    const interval = mean(intervals);
    const sample = {
      typing_speed: (keys * 60) / duration,
      key_press_duration: mean(durations),
      key_press_interval: interval,
      typing_rhythm_variation: Math.sqrt(
        mean(intervals.map((n) => (n - interval) ** 2)),
      ),
      mouse_speed: distance / duration,
      mouse_distance: distance,
      click_frequency: clicks / duration,
      session_duration: duration,
    };
    reset();
    return sample;
  }
  window.nexusLoginMetrics = () => {
    const duration = (performance.now() - start) / 1000;
    if (loginEnabled() && duration > 0 && keys >= 3) return measure(duration);
    reset();
    return null;
  };
  setInterval(async () => {
    if (loginEnabled()) return;
    const duration = (performance.now() - start) / 1000;
    if (
      !enabled ||
      document.hidden ||
      document.getElementById("app").hidden ||
      duration < 10 ||
      keys < 5
    ) {
      reset();
      return;
    }
    const sample = measure(duration);
    try {
      const result = await api("behavior/sample", { sample, consent: true });
      if (result.decision !== "ALLOW") restrict(result.message);
    } catch (error) {
      handleError(error);
    }
  }, 90000);
})();
