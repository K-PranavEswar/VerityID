import { useEffect } from "react";
import { api } from "../services/api";
export function useSessionMonitoring(user, enabled, onStatus) {
  useEffect(() => {
    if (
      !enabled ||
      !user?.behavioral_consent ||
      user.verification_status !== "Verified"
    )
      return;
    const fresh = () => ({
      start: performance.now(),
      count: 0,
      mean: 0,
      m2: 0,
      holds: 0,
      hold: 0,
      distance: 0,
      moveTime: 0,
      clicks: 0,
      pending: [],
    });
    let s = fresh(),
      blocked = false;
    const safe = (e) =>
      !blocked &&
      !document.hidden &&
      e.target instanceof Element &&
      e.target.matches("[data-behavior-safe]");
    const down = (e) => {
      if (!safe(e) || e.repeat) return;
      const t = performance.now();
      if (s.count) {
        const delta = t - s.last - s.mean;
        s.mean += delta / s.count;
        s.m2 += delta * (t - s.last - s.mean);
      }
      s.count++;
      s.last = t;
      s.pending.push(t);
    };
    const up = (e) => {
      if (safe(e) && s.pending.length) {
        s.hold += performance.now() - s.pending.shift();
        s.holds++;
      }
    };
    const move = (e) => {
      if (blocked || document.hidden) return;
      if (
        !(e.target instanceof Element) ||
        e.target.closest("input,textarea,select")
      ) {
        delete s.point;
        return;
      }
      const t = performance.now();
      if (s.point) {
        s.distance += Math.hypot(e.clientX - s.point.x, e.clientY - s.point.y);
        s.moveTime += t - s.point.t;
      }
      s.point = { x: e.clientX, y: e.clientY, t };
    };
    const click = (e) => {
      if (
        !blocked &&
        !document.hidden &&
        e.target instanceof Element &&
        !e.target.closest("input,textarea,select")
      )
        s.clicks++;
    };
    const pause = () => {
      s = fresh();
    };
    const sync = (e) => {
      if (e.key === "verity-consent-change") {
        blocked = true;
        pause();
      }
    };
    const blur = () => {
      s.pending = [];
    };
    const timer = setInterval(async () => {
      const record = s;
      s = fresh();
      if (
        blocked ||
        record.count < 12 ||
        record.holds < 3 ||
        record.distance < 30 ||
        record.clicks < 1 ||
        document.hidden
      )
        return;
      const duration = (performance.now() - record.start) / 1000;
      try {
        const { data } = await api.post("/behavior/samples", {
          typing_speed: (record.count * 60) / duration,
          key_press_duration: record.hold / record.holds,
          key_press_interval: record.mean,
          typing_rhythm_variation: Math.sqrt(
            Math.max(0, record.m2 / (record.count - 1)),
          ),
          mouse_speed: (record.distance * 1000) / Math.max(1, record.moveTime),
          mouse_distance: record.distance,
          click_frequency: record.clicks / duration,
          session_duration: duration,
        });
        onStatus(data.indicator);
        if (data.session_status === "Restricted")
          window.dispatchEvent(new Event("identity-access-changed"));
        if (data.session_status === "Revoked")
          window.dispatchEvent(new Event("session-ended"));
      } catch (e) {
        if (e.response?.status !== 429)
          onStatus(
            e.response?.data?.detail || "Session assessment unavailable",
          );
      }
    }, 90000);
    document.addEventListener("keydown", down);
    document.addEventListener("keyup", up);
    document.addEventListener("pointermove", move);
    document.addEventListener("click", click);
    document.addEventListener("visibilitychange", pause);
    window.addEventListener("storage", sync);
    document.addEventListener("focusout", blur);
    return () => {
      clearInterval(timer);
      document.removeEventListener("keydown", down);
      document.removeEventListener("keyup", up);
      document.removeEventListener("pointermove", move);
      document.removeEventListener("click", click);
      document.removeEventListener("visibilitychange", pause);
      window.removeEventListener("storage", sync);
      document.removeEventListener("focusout", blur);
      s = null;
    };
  }, [
    enabled,
    user?.behavioral_consent,
    user?.verification_status,
    user?.id,
    onStatus,
  ]);
}
