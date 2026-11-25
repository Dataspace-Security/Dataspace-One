import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Toaster } from "@/components/ui/sonner";
import { App } from "./App";
// Fonts ship inside the bundle rather than loading from a CDN: the private
// edition runs air-gapped, and a sign-in page that phones a third party for
// its typeface is the wrong first impression for a DLP product.
import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
// shadcn/ui + Tailwind v4: the theme entry. index.css pulls in the legacy
// design system as the "legacy" layer, so the two variable sets coexist
// (shadcn names vs the legacy --accent/--page names) and every shadcn
// utility wins over a legacy rule where they conflict.
import "./index.css";

const root = document.getElementById("root");
if (!root) {
  throw new Error("console: #root is missing from the page shell");
}

createRoot(root).render(
  <StrictMode>
    {/* BASE_URL is Vite's base: "/" unless the build set CONSOLE_BASE. */}
    <BrowserRouter basename={import.meta.env.BASE_URL.replace(/\/$/, "")}>
      {/* shadcn: TooltipProvider is required for tooltips/dropdowns to render;
          Toaster is the theme-aware (light/dark/system) notification surface. */}
      <TooltipProvider>
        <App />
        <Toaster />
      </TooltipProvider>
    </BrowserRouter>
  </StrictMode>,
);
