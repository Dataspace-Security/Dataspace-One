import { StrictMode, Suspense } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider, createBrowserRouter } from "react-router-dom";
import { MotionConfig } from "motion/react";
import { TooltipProvider } from "@/components/ui/tooltip";
import { Toaster } from "@/components/ui/sonner";
import { App, PageLoading } from "./App";
import { startTelemetry } from "./lib/telemetry";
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

startTelemetry();

const root = document.getElementById("root");
if (!root) {
  throw new Error("console: #root is missing from the page shell");
}

// A data router, with the whole app as one splat route that keeps its own
// <Routes> (App.tsx): the descendant routes are unchanged, and pages get
// what only a data router offers -- useBlocker, which the policy editor's
// "leave without saving?" guard needs to catch a sidebar click or Back.
// BASE_URL is Vite's base: "/" unless the build set CONSOLE_BASE.
const router = createBrowserRouter(
  [
    {
      path: "*",
      element: (
        // shadcn: TooltipProvider is required for tooltips/dropdowns to
        // render; Toaster is the theme-aware notification surface.
        // MotionConfig (CHARTS-AND-MOTION §4): Framer's effects follow the
        // user's reduced-motion preference; GSAP's own effects check it in
        // lib/motion.ts.
        <TooltipProvider>
          <MotionConfig reducedMotion="user">
            {/* The public pages (status, trust, sign-up, clean-up) load
                lazily outside the shell's own boundary. */}
            <Suspense fallback={<PageLoading />}>
              <App />
            </Suspense>
            <Toaster />
          </MotionConfig>
        </TooltipProvider>
      ),
    },
  ],
  { basename: import.meta.env.BASE_URL.replace(/\/$/, "") || undefined },
);

createRoot(root).render(
  <StrictMode>
    <RouterProvider router={router} />
  </StrictMode>,
);
