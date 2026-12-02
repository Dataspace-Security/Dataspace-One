import * as Sentry from "@sentry/react";

declare global {
  interface Window {
    __DSSONE_SENTRY_DSN?: string;
  }
}

// startTelemetry reports uncaught console errors to Temps when a DSN is
// present. The DSN comes from the Vite build (VITE_SENTRY_DSN) or from the
// script the server inserts when SENTRY_DSN is set at runtime. Events go to
// this origin's tunnel, so the page never opens a connection to Temps itself
// and never sees an OpenTelemetry token.
export function startTelemetry(): void {
  const dsn = import.meta.env.VITE_SENTRY_DSN || window.__DSSONE_SENTRY_DSN;
  if (!dsn) return;
  Sentry.init({
    dsn,
    tunnel: "/api/v1/telemetry/sentry",
    dataCollection: {
      userInfo: false,
      cookies: false,
      httpHeaders: false,
      httpBodies: [],
      urlQueryParams: false,
    },
    beforeSend(event) {
      delete event.request;
      if (event.user) event.user = {};
      return event;
    },
  });
}
