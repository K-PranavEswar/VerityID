import React from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Routes, Route, Link } from "react-router-dom";
import { SessionProvider } from "./context/Session";
import Landing from "./pages/Landing";
import Connect from "./pages/Connect";
import Auth from "./pages/Auth";
import Workspace from "./layouts/Workspace";
import "./style.css";
createRoot(document.getElementById("root")).render(
  <BrowserRouter>
    <SessionProvider>
      <Routes>
        <Route path="/" element={<Landing />} />
        <Route path="/connect" element={<Connect />} />
        {[
          ["register", "register"],
          ["login", "login"],
          ["admin-login", "admin"],
        ].map(([path, mode]) => (
          <Route
            key={path}
            path={path}
            element={<Auth key={mode} mode={mode} />}
          />
        ))}
        <Route path="/workspace/:page?" element={<Workspace />} />
        <Route
          path="*"
          element={
            <main className="wide formwrap">
              <h2>Page not found</h2>
              <Link to="/">Return home</Link>
            </main>
          }
        />
      </Routes>
    </SessionProvider>
  </BrowserRouter>,
);
