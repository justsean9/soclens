/// <reference types="vite/client" />
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./index.css";
import "./themes/theme_overrides.css";

async function bootstrap() {
  if (
    import.meta.env.DEV &&
    !("__TAURI_INTERNALS__" in window) &&
    new URLSearchParams(window.location.search).has("preview")
  ) {
    await import("./ipc/devPreview");
  }

  createRoot(document.getElementById("root")!).render(
    <StrictMode>
      <ErrorBoundary>
        <App />
      </ErrorBoundary>
    </StrictMode>,
  );
}

void bootstrap();
