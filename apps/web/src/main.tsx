import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router";
import { App } from "./App";
import { SessionStore } from "./stores/SessionStore";
import { ThemeStore } from "./stores/ThemeStore";
import "./index.css";

const root = document.getElementById("root");
if (!root) throw new Error("Missing #root");

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <App theme={new ThemeStore()} session={new SessionStore()} />
    </BrowserRouter>
  </StrictMode>,
);
