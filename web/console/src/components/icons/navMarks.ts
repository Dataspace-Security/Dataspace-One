import { createLucideIcon } from "lucide-react";

/*
 * Three sidebar row marks the mockup draws from the Tabler set where lucide
 * has no match (lucide's own stroke and size rules apply): a person with a
 * question mark (Requests), the vertical USB plug (Device control) and the
 * report clipboard with bars (Compliance).
 */
export const UserQuestion = createLucideIcon("user-question", [
  ["path", { d: "M8 7a4 4 0 1 0 8 0a4 4 0 0 0 -8 0", key: "head" }],
  ["path", { d: "M6 21v-2a4 4 0 0 1 4 -4h3.5", key: "body" }],
  ["path", { d: "M19 22v.01", key: "dot" }],
  [
    "path",
    {
      d: "M19 19a2.003 2.003 0 0 0 .914 -3.782a1.98 1.98 0 0 0 -2.414 .483",
      key: "q",
    },
  ],
]);

export const UsbVertical = createLucideIcon("usb-vertical", [
  ["path", { d: "M10 19a2 2 0 1 0 4 0a2 2 0 1 0 -4 0", key: "base" }],
  ["path", { d: "M12 17v-11.5", key: "stem" }],
  ["path", { d: "M7 10v3l5 3", key: "left" }],
  ["path", { d: "M12 14.5l5 -2v-2.5", key: "right" }],
  ["path", { d: "M16 10h2v-2h-2z", key: "square" }],
  ["path", { d: "M6 9a1 1 0 1 0 2 0a1 1 0 1 0 -2 0", key: "circle" }],
  ["path", { d: "M10 5.5h4l-2 -2.5z", key: "tip" }],
]);

export const ReportAnalytics = createLucideIcon("report-analytics", [
  [
    "path",
    {
      d: "M9 5h-2a2 2 0 0 0 -2 2v12a2 2 0 0 0 2 2h10a2 2 0 0 0 2 -2v-12a2 2 0 0 0 -2 -2h-2",
      key: "board",
    },
  ],
  [
    "path",
    {
      d: "M9 5a2 2 0 0 1 2 -2h2a2 2 0 0 1 2 2a2 2 0 0 1 -2 2h-2a2 2 0 0 1 -2 -2z",
      key: "clip",
    },
  ],
  ["path", { d: "M9 17v-5", key: "b1" }],
  ["path", { d: "M12 17v-1", key: "b2" }],
  ["path", { d: "M15 17v-3", key: "b3" }],
]);
