import { useState, useEffect } from "react";
import { api, problem } from "../services/api";
export function useRecords(path) {
  const [state, setState] = useState({}),
    [version, setVersion] = useState(0);
  useEffect(() => {
    if (!path) return;
    const ctrl = new AbortController();
    api
      .get(path, { signal: ctrl.signal })
      .then((r) => setState({ path, version, data: r.data }))
      .catch((e) => {
        if (!ctrl.signal.aborted)
          setState({ path, version, error: problem(e) });
      });
    return () => ctrl.abort();
  }, [path, version]);
  return {
    ...(state.path === path && state.version === version ? state : {}),
    reload: () => setVersion((v) => v + 1),
  };
}
