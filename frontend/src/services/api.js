import axios from "axios";
export const api = axios.create({ baseURL: "/api", timeout: 20000 });
api.interceptors.request.use((config) => {
  if (
    config.url === "/auth/register" ||
    config.url?.startsWith("/zk/") ||
    config.url?.startsWith("/identity/") ||
    config.url?.startsWith("/integration/")
  )
    config.timeout = 90000;
  let device = localStorage.getItem("verity-device");
  if (!device) {
    device = crypto.randomUUID();
    localStorage.setItem("verity-device", device);
  }
  config.headers["X-Device-ID"] = device;
  config.headers["X-Verity-Request"] = "1";
  config.headers["X-CSRF-Token"] =
    document.cookie
      .split("; ")
      .find((s) => s.startsWith("verity_csrf="))
      ?.slice(12) || "";
  return config;
});
api.interceptors.response.use(
  (r) => {
    if (
      ["post", "put", "delete"].includes(r.config.method) &&
      ["/behavior/consent", "/behavior/profile"].includes(r.config.url)
    ) {
      localStorage.setItem("verity-consent-change", crypto.randomUUID());
    }
    if (
      ["/auth/login", "/auth/logout"].includes(r.config.url) ||
      (r.config.url === "/auth/challenge/verify" && r.data.id)
    )
      localStorage.setItem("verity-session-change", crypto.randomUUID());
    return r;
  },
  (error) => {
    if (
      error.response?.headers?.["x-identity-access"] ||
      error.response?.headers?.["x-session-restricted"]
    )
      window.dispatchEvent(new Event("identity-access-changed"));
    if (
      error.response?.status === 401 &&
      location.pathname.startsWith("/workspace") &&
      error.config?.url !== "/users/me" &&
      !error.config?.url?.startsWith("/auth/mfa/") &&
      error.config?.url !== "/auth/challenge/verify"
    )
      window.dispatchEvent(new Event("session-ended"));
    return Promise.reject(error);
  },
);
export const problem = (e) =>
  e.response?.data?.detail ||
  "The service could not be reached. Please try again.";
