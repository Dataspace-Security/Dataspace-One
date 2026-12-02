import {
  Archive,
  Camera,
  Clipboard,
  Cloud,
  Code,
  File,
  FileCheck,
  Globe,
  HardDrive,
  Mail,
  MessageSquare,
  Network,
  Printer,
  Sparkles,
  Usb,
  type LucideIcon,
} from "lucide-react";
import { channelColor, channelLabel } from "../lib/format";
import { cn } from "@/lib/utils";

/*
 * The channel's icon (the lucide equivalents of the mockups' Tabler icons:
 * USB ti-usb, Cloud sync ti-cloud, AI prompt ti-sparkles, Email ti-mail,
 * Browser ti-world-upload, Print ti-printer, File write ti-file), for the
 * Incidents queue and the Events table. Used by those pages only.
 */
const ICONS: Record<string, LucideIcon> = {
  ai_prompt: Sparkles,
  ai_response: MessageSquare,
  archive: Archive,
  browser_upload: Globe,
  clipboard: Clipboard,
  cloud_sync: Cloud,
  code_push: Code,
  email: Mail,
  file: File,
  fim: FileCheck,
  network_share: Network,
  print: Printer,
  removable: HardDrive,
  screenshot: Camera,
  usb: Usb,
};

export function ChannelIcon({
  channel,
  className,
}: {
  channel: string | null | undefined;
  className?: string;
}) {
  const Icon = ICONS[channel ?? ""] ?? File;
  return (
    <Icon
      aria-hidden="true"
      className={cn("size-3.5 shrink-0", className)}
      style={{ color: channelColor(channel) }}
    />
  );
}

/** The channel as the mockup's neutral value chip: the slate tint with a
 *  22 % border of its text colour, the icon in the channel's colour, then
 *  its name. */
export function ChannelChip({
  channel,
}: {
  channel: string | null | undefined;
}) {
  return (
    <span className="inline-flex h-[22px] items-center gap-1.5 whitespace-nowrap rounded-[6px] border border-[color-mix(in_srgb,var(--tone-neutral-fg)_22%,transparent)] bg-tone-neutral-bg px-2 text-xs font-medium text-tone-neutral-fg">
      <ChannelIcon channel={channel} />
      {channelLabel(channel)}
    </span>
  );
}
