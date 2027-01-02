import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import "./styles.css";

const isTauriDesktop =
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

if ("serviceWorker" in navigator && import.meta.env.PROD && !isTauriDesktop) {
  window.addEventListener("load", () => {
    void navigator.serviceWorker.register("/sw.js").catch(() => {});
  });
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>
);
