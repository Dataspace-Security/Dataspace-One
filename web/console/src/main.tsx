import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { App } from "./App";
// Fonts ship inside the bundle rather than loading from a CDN: the private
// edition runs air-gapped, and a sign-in page that phones a third party for
// its typeface is the wrong first impression for a DLP product.
import "@fontsource-variable/manrope";
import "@fontsource-variable/bricolage-grotesque";
import "@fontsource-variable/jetbrains-mono";
import "./styles.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("console: #root is missing from the page shell");
}

createRoot(root).render(
  <StrictMode>
    <BrowserRouter>
      <App />
    </BrowserRouter>
  </StrictMode>,
);
