// Generated from internal/capabilities (the support matrix). Do not edit:
// change the table there and run
// go test ./internal/capabilities -run TestTheGeneratedFilesAreCurrent -update

export type SupportLevel = "enforce" | "monitor" | "absent";

export interface ChannelSupport {
  windows: SupportLevel;
  macos: SupportLevel;
  linux: SupportLevel;
  asks: boolean;
}

export const CHANNEL_SUPPORT: Record<string, ChannelSupport> = {
  browser_upload: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: true,
  },
  ai_prompt: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: true,
  },
  ai_response: {
    windows: "monitor",
    macos: "monitor",
    linux: "monitor",
    asks: true,
  },
  email: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: true,
  },
  usb: {
    windows: "monitor",
    macos: "absent",
    linux: "enforce",
    asks: false,
  },
  network_share: {
    windows: "monitor",
    macos: "absent",
    linux: "enforce",
    asks: false,
  },
  file: {
    windows: "monitor",
    macos: "absent",
    linux: "monitor",
    asks: false,
  },
  fim: {
    windows: "monitor",
    macos: "absent",
    linux: "monitor",
    asks: false,
  },
  cloud_sync: {
    windows: "monitor",
    macos: "monitor",
    linux: "monitor",
    asks: false,
  },
  archive: {
    windows: "absent",
    macos: "absent",
    linux: "absent",
    asks: false,
  },
  code_push: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: true,
  },
  clipboard: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: false,
  },
  print: {
    windows: "enforce",
    macos: "enforce",
    linux: "enforce",
    asks: false,
  },
  screenshot: {
    windows: "monitor",
    macos: "monitor",
    linux: "monitor",
    asks: false,
  },
  bluetooth: {
    windows: "monitor",
    macos: "monitor",
    linux: "enforce",
    asks: false,
  },
  messaging: {
    windows: "monitor",
    macos: "monitor",
    linux: "enforce",
    asks: false,
  },
  rdp: {
    windows: "monitor",
    macos: "monitor",
    linux: "enforce",
    asks: false,
  },
  file_transfer: {
    windows: "monitor",
    macos: "monitor",
    linux: "enforce",
    asks: false,
  },
};
