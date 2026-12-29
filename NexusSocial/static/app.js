"use strict";
const $ = (id) => document.getElementById(id);
const state = {
  user: null,
  mode: "demo",
  auth: "login",
  view: "feed",
  posts: [],
  openComments: new Set(),
};
function el(tag, cls, content) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (content !== undefined) node.textContent = String(content);
  return node;
}
function initials(name) {
  return (
    (name || "?")
      .trim()
      .split(/\s+/)
      .slice(0, 2)
      .map((v) => v[0]?.toUpperCase())
      .join("") || "?"
  );
}
function dateText(ts) {
  return ts
    ? new Date(ts * 1000).toLocaleString([], {
        dateStyle: "medium",
        timeStyle: "short",
      })
    : "Not available";
}
function setText(id, value) {
  $(id).textContent = value;
}
function notice(id, message, style = "error") {
  const node = $(id);
  node.className = "notice " + style;
  node.textContent = message;
  node.hidden = !message;
}
async function api(path, payload) {
  const options = {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  };
  let device = localStorage.getItem("nexus-device");
  if (!device) {
    device = crypto.randomUUID();
    localStorage.setItem("nexus-device", device);
  }
  options.headers["X-Nexus-Device"] = device;
  if (payload !== undefined) {
    options.method = "POST";
    options.headers["Content-Type"] = "application/json";
    options.headers["X-Nexus-Request"] = "1";
    options.body = JSON.stringify(payload);
  }
  let response;
  try {
    response = await fetch("/api/" + path, options);
  } catch {
    throw new Error("Cannot reach the Nexus Social server.");
  }
  const data = await response.json();
  if (!response.ok) {
    const err = new Error(data.error || "Request failed.");
    err.code = data.code;
    throw err;
  }
  return data;
}
function updateAuth() {
  const register = state.auth === "register";
  $("register-fields").hidden = !register;
  $("login-fields").hidden = register;
  $("display-name").hidden = document.querySelector(
    'label[for="display-name"]',
  ).hidden = state.mode === "api";
  $("display-name").required = register && state.mode === "demo";
  $("login-privacy").hidden = register || state.mode !== "api";
  for (const id of ["username", "email"]) $(id).required = register;
  $("login").required = !register;
  $("password").minLength = register ? 12 : 1;
  $("password").autocomplete = register ? "new-password" : "current-password";
  $("password-hint").hidden = !register;
  $("scenario-wrap").hidden = state.mode !== "demo";
  setText(
    "auth-mode",
    state.mode === "demo" ? "●  LOCAL DEMO MODE" : "VerityID Protection",
  );
  setText("auth-title", register ? "Join Nexus." : "Welcome back.");
  setText(
    "auth-subtitle",
    state.mode === "api"
      ? register
        ? "Use your registered VerityID email and a separate Nexus password."
        : "Sign in with your Nexus password. VerityID will verify your linked identity."
      : register
        ? "Create an account to connect with your community."
        : "Sign in to continue to your verified social space.",
  );
  $("auth-submit").replaceChildren(
    document.createTextNode(register ? "Create account" : "Sign in"),
    el("span", "", "→"),
  );
  $("auth-switch").replaceChildren(
    document.createTextNode(
      register ? "Already have an account? " : "New to Nexus? ",
    ),
  );
  const button = el(
    "button",
    "text-button",
    register ? "Sign in" : "Create an account",
  );
  button.type = "button";
  button.addEventListener("click", () => {
    state.auth = register ? "login" : "register";
    notice("auth-feedback", "");
    $("password").value = "";
    updateAuth();
  });
  $("auth-switch").append(button);
}
function showAuth(message = "", kind = "error") {
  state.user = null;
  const consent = document.getElementById("behavior-consent");
  if (consent) {
    consent.checked = false;
    consent.dispatchEvent(new Event("change"));
  }
  state.auth = "login";
  state.posts = [];
  state.openComments.clear();
  state.restricted = false;
  $("login-consent").checked = false;
  $("notifications").replaceChildren();
  $("feed").replaceChildren();
  $("profile-feed").replaceChildren();
  $("post-body").value = "";
  $("create-post").disabled = true;
  setText("post-count", "0 / 500");
  $("loading").hidden = true;
  $("app").hidden = true;
  $("auth").hidden = false;
  $("auth-form").reset();
  $("password").type = "password";
  setText("toggle-password", "Show");
  updateAuth();
  notice("auth-feedback", message, kind);
}
function showApp(user, restricted = false) {
  state.user = user;
  state.restricted = restricted;
  $("loading").hidden = true;
  $("auth").hidden = true;
  $("app").hidden = false;
  for (const id of ["side-avatar", "composer-avatar", "profile-avatar"])
    setText(id, initials(user.display_name));
  for (const id of ["side-name", "profile-name"])
    setText(id, user.display_name);
  for (const id of ["side-username", "profile-handle"])
    setText(id, "@" + user.username);
  setText(
    "profile-date",
    "Joined " +
      new Date(user.created_at * 1000).toLocaleDateString([], {
        month: "long",
        year: "numeric",
      }),
  );
  setText(
    "side-mode",
    state.mode === "demo"
      ? "Local demonstration · simulated decisions"
      : "Connected to VerityID",
  );
  const caption =
    state.mode === "demo"
      ? "Your account received a simulated allowed decision. No genuine identity proof was checked."
      : "VerityID verified your credential and this session.";
  setText("trust-caption", caption);
  setText("security-caption", caption);
  setText(
    "security-time",
    "Last allowed decision: " + dateText(user.checked_at),
  );
  setText(
    "integration-label",
    state.mode === "demo"
      ? "Simulated decision layer"
      : "Identity verification",
  );
  setText(
    "connection-mode",
    state.mode === "demo"
      ? "Demo mode — no external verification request is sent."
      : "Your credential is checked automatically.",
  );
  notice("app-feedback", "");
  setVerified(!restricted);
  loadNotifications();
  showView(restricted ? "security" : "feed");
}
function setVerified(verified) {
  $("verified-badge").hidden = !verified || state.mode !== "api";
  const label = verified
    ? state.mode === "api"
      ? "Identity is Valid"
      : "Simulated verification"
    : "Verification required";
  document
    .querySelectorAll(
      ".valid-chip,.trust-card h3,.security-card .large-check + h2",
    )
    .forEach((n) => (n.textContent = label));
  $("secure-signin").hidden = verified;
  document.querySelectorAll(".large-check,.trust-icon").forEach((n) => {
    n.textContent = verified && state.mode === "api" ? "✓" : "–";
  });
  $("behavior-consent").disabled = !verified || state.mode !== "api";
  if (!verified) {
    $("account-alerts").hidden = false;
    setText(
      "trust-caption",
      "Protected activity is paused until secure verification completes.",
    );
    setText(
      "security-caption",
      "You can still read and respond to your account notifications.",
    );
  }
}
function restrict(message) {
  state.restricted = true;
  setVerified(false);
  $("behavior-consent").checked = false;
  $("behavior-consent").dispatchEvent(new Event("change"));
  notice("app-feedback", message, "warning");
  showView("security");
  loadNotifications();
}
function handleError(err, id = "app-feedback") {
  if (err.code === "unauthorized" && state.user)
    return showAuth("Your session has ended. Please sign in again.", "warning");
  if (["blocked", "verification_unavailable"].includes(err.code) && state.user)
    return restrict(err.message);
  notice(
    id,
    err.message,
    err.code === "verification_unavailable" ? "warning" : "error",
  );
}
$("auth-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  notice("auth-feedback", "");
  $("auth-submit").disabled = true;
  setText("auth-submit", "Verifying…");
  try {
    const body = { password: $("password").value };
    if (state.mode === "demo") body.scenario = $("scenario").value;
    if (state.auth === "register")
      Object.assign(body, {
        username: $("username").value,
        email: $("email").value,
        display_name: $("display-name").value,
      });
    else {
      body.login = $("login").value;
      if (state.mode === "api" && $("login-consent").checked)
        Object.assign(body, {
          consent: true,
          sample: window.nexusLoginMetrics?.(),
        });
    }
    const response = await api(state.auth, body);
    if (response.url) {
      $("password").value = "";
      location.assign(response.url);
      return;
    }
    if (response.verification_required) {
      $("password").value = "";
      location.assign(response.holder_url);
      return;
    }
    state.mode = response.mode;
    showApp(response.user);
    $("auth-form").reset();
  } catch (err) {
    if (err.code === "blocked")
      notice(
        "auth-feedback",
        "Account blocked. Identity was not allowed or the account was already blocked.",
      );
    else handleError(err, "auth-feedback");
    if (state.auth === "register" && err.code === "verification_unavailable") {
      state.auth = "login";
      $("login").value = $("username").value;
      updateAuth();
    }
  } finally {
    $("auth-submit").disabled = false;
    updateAuth();
  }
});
$("toggle-password").addEventListener("click", () => {
  const show = $("password").type === "password";
  $("password").type = show ? "text" : "password";
  setText("toggle-password", show ? "Hide" : "Show");
});
async function signout() {
  try {
    await api("logout", {});
    showAuth("You have been signed out.", "");
  } catch (err) {
    handleError(err);
  }
}
$("signout").addEventListener("click", signout);
$("mobile-signout").addEventListener("click", signout);
document
  .querySelectorAll("[data-view]")
  .forEach((button) =>
    button.addEventListener("click", () => showView(button.dataset.view)),
  );
function showView(view) {
  if (state.restricted) view = "security";
  state.view = view;
  for (const v of ["feed", "profile", "security"])
    $(v + "-view").hidden = v !== view;
  document
    .querySelectorAll(".nav-link")
    .forEach((button) =>
      button.classList.toggle("active", button.dataset.view === view),
    );
  if (view === "security") {
    if (!state.restricted) loadChecks();
    else $("checks").replaceChildren();
  } else loadFeed();
}
async function loadFeed() {
  try {
    const response = await api("feed");
    state.posts = response.posts;
    renderFeeds();
  } catch (err) {
    handleError(err);
  }
}
function empty(message, description) {
  const box = el("div", "card empty");
  box.append(
    el("div", "empty-icon", "✦"),
    el("h3", "", message),
    el("p", "small muted", description),
  );
  return box;
}
function renderFeeds() {
  const all = $("feed"),
    own = $("profile-feed");
  all.replaceChildren();
  own.replaceChildren();
  if (!state.posts.length)
    all.append(
      empty(
        "Start the conversation",
        "Share your first post with the Nexus community.",
      ),
    );
  else for (const post of state.posts) all.append(postNode(post));
  const mine = state.posts.filter((post) => post.user_id === state.user.id);
  if (!mine.length)
    own.append(empty("No posts yet", "Your posts will appear here."));
  else for (const post of mine) own.append(postNode(post));
}
function actionButton(icon, label, onClick, cls = "") {
  const btn = el("button", cls);
  btn.type = "button";
  btn.append(el("span", "action-icon", icon), el("span", "", label));
  btn.addEventListener("click", onClick);
  return btn;
}
function postNode(post) {
  const card = el("article", "card post");
  const head = el("div", "post-head"),
    author = el("div");
  author.append(
    el("strong", "", post.display_name),
    el(
      "span",
      "post-meta",
      "@" + post.username + " · " + dateText(post.created_at),
    ),
  );
  head.append(el("span", "avatar", initials(post.display_name)), author);
  card.append(head, el("p", "post-body", post.body));
  const actions = el("div", "post-actions");
  actions.append(
    actionButton(
      post.liked ? "♥" : "♡",
      post.like_count + " " + (post.like_count === 1 ? "like" : "likes"),
      async () => {
        try {
          await api("posts/" + post.id + "/like", {});
          await loadFeed();
        } catch (err) {
          handleError(err);
        }
      },
      post.liked ? "liked" : "",
    ),
  );
  actions.append(
    actionButton(
      "◌",
      post.comments.length +
        " " +
        (post.comments.length === 1 ? "comment" : "comments"),
      () => {
        if (state.openComments.has(post.id)) state.openComments.delete(post.id);
        else state.openComments.add(post.id);
        renderFeeds();
      },
    ),
  );
  if (post.user_id === state.user.id)
    actions.append(
      actionButton(
        "×",
        "Delete",
        async () => {
          if (!window.confirm("Delete this post and its comments?")) return;
          try {
            await api("posts/" + post.id + "/delete", {});
            await loadFeed();
          } catch (err) {
            handleError(err);
          }
        },
        "delete",
      ),
    );
  card.append(actions);
  if (state.openComments.has(post.id)) {
    const comments = el("div", "comments");
    for (const comment of post.comments) {
      const item = el("div", "comment"),
        content = el("div", "comment-content");
      content.append(
        el("strong", "", comment.display_name + " · @" + comment.username),
        el("p", "", comment.body),
      );
      item.append(
        el("span", "avatar", initials(comment.display_name)),
        content,
      );
      comments.append(item);
    }
    if (!post.comments.length)
      comments.append(el("p", "small muted", "No comments yet."));
    const form = el("form", "comment-form"),
      input = el("input"),
      submit = el("button", "primary", "Reply");
    input.placeholder = "Write a comment…";
    input.setAttribute("aria-label", "Write a comment");
    input.maxLength = 240;
    input.required = true;
    submit.type = "submit";
    form.append(input, submit);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!input.value.trim()) return;
      submit.disabled = true;
      try {
        await api("posts/" + post.id + "/comment", { body: input.value });
        await loadFeed();
      } catch (err) {
        handleError(err);
        submit.disabled = false;
      }
    });
    comments.append(form);
    card.append(comments);
  }
  return card;
}
$("post-body").addEventListener("input", () => {
  setText("post-count", $("post-body").value.length + " / 500");
  $("create-post").disabled = !$("post-body").value.trim();
});
$("create-post").addEventListener("click", async () => {
  const body = $("post-body").value.trim();
  if (!body) return;
  $("create-post").disabled = true;
  try {
    await api("posts", { body });
    $("post-body").value = "";
    setText("post-count", "0 / 500");
    await loadFeed();
  } catch (err) {
    handleError(err);
    $("create-post").disabled = false;
  }
});
$("refresh-feed").addEventListener("click", loadFeed);
async function loadChecks() {
  const target = $("checks");
  target.replaceChildren(el("p", "check-row small muted", "Loading…"));
  try {
    const result = await api("checks");
    target.replaceChildren();
    if (!result.checks.length)
      target.append(
        el("p", "check-row small muted", "No verification records."),
      );
    for (const check of result.checks) {
      const row = el("div", "check-row"),
        desc = el("div");
      desc.append(
        el("strong", "", check.event),
        el("span", "", dateText(check.checked_at) + " · " + check.mode),
      );
      const cls =
        check.decision === "not_allowed"
          ? " denied"
          : check.decision === "unavailable"
            ? " unknown"
            : "";
      const label =
        check.decision === "allowed"
          ? "Allowed"
          : check.decision === "not_allowed"
            ? "Not allowed"
            : "Unavailable";
      row.append(desc, el("span", "result" + cls, label));
      target.append(row);
    }
  } catch (err) {
    handleError(err);
  }
}
$("secure-signin").onclick = () =>
  showAuth("Sign in to verify your account again.", "warning");
async function loadNotifications() {
  if (!state.user || state.mode !== "api") return;
  try {
    const result = await api("notifications");
    $("notifications").replaceChildren();
    $("account-alerts").hidden =
      !result.notifications.length && !state.restricted;
    for (const item of result.notifications) {
      const row = el("div", "check-row"),
        text = el("div");
      text.append(el("strong", "", item.title), el("p", "", item.message));
      row.append(text);
      if (item.response) row.append(el("span", "", item.response));
      else
        for (const [label, value] of [
          ["This was me", true],
          ["Not me", false],
        ]) {
          const button = el("button", "secondary", label);
          button.onclick = async () => {
            button.disabled = true;
            try {
              const reply = await api("notifications/respond", {
                alert_id: item.alert_id,
                belongs_to_me: value,
              });
              notice("app-feedback", reply.message, "warning");
              if (!value) restrict(reply.message);
              await loadNotifications();
            } catch (error) {
              handleError(error);
            } finally {
              button.disabled = false;
            }
          };
          row.append(button);
        }
      $("notifications").append(row);
    }
  } catch (error) {
    if (error.code === "unauthorized") handleError(error);
  }
}
async function refreshSecurity() {
  if (!state.user || document.hidden) return;
  await loadNotifications();
  if (!state.user || state.restricted) return;
  try {
    const result = await api("me");
    if (!result.user) return showAuth("Please sign in again.");
    if (result.restricted)
      restrict("Secure verification is required to continue.");
  } catch (error) {
    restrict(error.message);
  }
}
setInterval(refreshSecurity, 15000);
document.addEventListener("visibilitychange", refreshSecurity);
(async () => {
  try {
    const config = await api("me");
    state.mode = config.mode;
    if (location.hash === "#verity-start" && state.mode === "api") {
      history.replaceState(null, "", "/");
      return showAuth();
    }
    if (["#verity-complete", "#verity-legacy"].includes(location.hash)) {
      const legacy = location.hash === "#verity-legacy";
      history.replaceState(null, "", "/");
      const result = await api(
        legacy ? "verification/complete" : "sso/complete",
        {},
      );
      if (result.registered) return showAuth(result.message, "success");
      if (result.user) showApp(result.user);
      else showAuth(result.message, "warning");
      return;
    }
    if (config.user) showApp(config.user, config.restricted);
    else showAuth();
  } catch (err) {
    showAuth(err.message);
  }
})();
