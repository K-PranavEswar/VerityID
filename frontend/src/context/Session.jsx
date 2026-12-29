import { createContext, useCallback, useContext, useState, useEffect, useRef } from "react";
import { api, problem } from "../services/api";
import { instant } from "../utils/format";
const Context = createContext(null);
export const useSession = () => useContext(Context);
export function SessionProvider({ children }) {
  const [user, updateUser] = useState(null),
    [ready, setReady] = useState(false),
    [error, setError] = useState("");
  const [dark, setDark] = useState(
    () => localStorage.getItem("verity-theme") === "dark",
  );
  const pending = useRef(null);
  function setUser(account) {
    // A profile request started before login/logout belongs to the old cookie.
    pending.current?.abort();
    updateUser(account);
    setError("");
    setReady(true);
  }
  const refresh = useCallback(() => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const { signal } = controller;
    return api
      .get("/users/me", { signal })
      .then((r) => {
        if (signal.aborted) return;
        updateUser(r.data);
        setError("");
      })
      .catch((e) => {
        if (signal.aborted) return;
        updateUser(null);
        setError([401, 403].includes(e.response?.status) ? "" : problem(e));
      })
      .finally(() => {
        if (!signal.aborted) setReady(true);
      });
  }, []);
  useEffect(() => {
    refresh();
    const clear = () => setUser(null);
    const syncSession = (e) => {
      if (["verity-consent-change", "verity-session-change"].includes(e.key))
        refresh();
    };
    window.addEventListener("session-ended", clear);
    window.addEventListener("identity-access-changed", refresh);
    window.addEventListener("storage", syncSession);
    return () => {
      pending.current?.abort();
      window.removeEventListener("session-ended", clear);
      window.removeEventListener("identity-access-changed", refresh);
      window.removeEventListener("storage", syncSession);
    };
  }, [refresh]);
  useEffect(() => {
    if (!user?.session_identity_allowed || !user.session_valid_until) return;
    const delay = instant(user.session_valid_until).getTime() - Date.now();
    const timer = setTimeout(refresh, Math.max(1000, delay));
    return () => clearTimeout(timer);
  }, [user?.session_valid_until, user?.session_identity_allowed, refresh]);
  useEffect(() => {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    localStorage.setItem("verity-theme", dark ? "dark" : "light");
  }, [dark]);
  return (
    <Context.Provider
      value={{ user, setUser, ready, error, refresh, dark, setDark }}
    >
      {children}
    </Context.Provider>
  );
}
