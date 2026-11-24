import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { App } from "./App";
// Fonts ship inside the bundle rather than loading from a CDN: the private
// edition runs air-gapped, and a sign-in page that phones a third party for
// its typeface is the wrong first impression for a DLP product.
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
// shadcn/ui + Tailwind v4: the theme entry. Loaded before styles.css so the
// app's existing Ink & Signal rules still override where they conflict; the
// two variable sets coexist (shadcn names vs the legacy --accent/--page names).
import "./index.css";
import "./styles.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("console: #root is missing from the page shell");
}

createRoot(root).render(
  <StrictMode>
    {/* BASE_URL is Vite's base: "/" unless the build set CONSOLE_BASE. */}
    <BrowserRouter basename={import.meta.env.BASE_URL.replace(/\/$/, "")}>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
