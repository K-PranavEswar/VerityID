import { useEffect, useState } from "react";

// Both sign-in forms accept a six-digit authenticator code or a recovery code.
export function isRecovery(code) {
  return Boolean(code.trim()) && !/^\d{6}$/.test(code.trim());
}

export function useRecoveryLock(key) {
  // Keep only a display deadline across a login-page reload. The API enforces
  // the limit and returns the current remaining time after password validation.
  const [until, setUntil] = useState(() =>
    key ? Number(sessionStorage.getItem(key)) : 0,
  );
  const [now, setNow] = useState(Date.now);
  function start(seconds = 0) {
    const deadline = seconds > 0 ? Date.now() + seconds * 1000 : 0;
    if (key) {
      if (deadline) sessionStorage.setItem(key, String(deadline));
      else sessionStorage.removeItem(key);
    }
    setNow(Date.now());
    setUntil(deadline);
  }
  useEffect(() => {
    if (!until) return;
    const timer = setInterval(() => {
      const current = Date.now();
      setNow(current);
      if (current >= until) {
        setUntil(0);
        if (key) sessionStorage.removeItem(key);
      }
    }, 1000);
    return () => clearInterval(timer);
  }, [until, key]);
  function handle(error) {
    const response = error.response;
    if (response?.status !== 429 ||
        response.headers["x-recovery-attempts-remaining"] !== "0")
      return false;
    start(Number(response.headers["retry-after"]));
    return true;
  }
  const seconds = Math.max(0, Math.ceil((until - now) / 1000));
  const time = [Math.floor(seconds / 60), seconds % 60]
    .map((n) => String(n).padStart(2, "0"))
    .join(":");
  return {
    start,
    handle,
    countdown: seconds ? `Recovery codes locked. Try again in ${time}.` : "",
  };
}
