import {
  CircleCheckIcon,
  InfoIcon,
  Loader2Icon,
  OctagonXIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { Toaster as Sonner, type ToasterProps } from "sonner";
import { useThemeStore } from "@/store/theme";

/**
 * shadcn's Toaster, wired to the app's own theme store instead of next-themes
 * (this is a Vite app that switches light/dark through `data-theme` in
 * store/theme.ts, not next-themes' `.dark` class). So toasts follow the same
 * light/dark setting as every other component, and the popover colours come
 * from the theme CSS variables.
 */
const Toaster = ({ ...props }: ToasterProps) => {
  const theme = useThemeStore((s) => s.theme);
  const sonnerTheme = theme === "system" ? "system" : theme;

  return (
    <Sonner
      theme={sonnerTheme as ToasterProps["theme"]}
      className="toaster group"
      icons={{
        success: <CircleCheckIcon className="size-4" />,
        info: <InfoIcon className="size-4" />,
        warning: <TriangleAlertIcon className="size-4" />,
        error: <OctagonXIcon className="size-4" />,
        loading: <Loader2Icon className="size-4 animate-spin" />,
      }}
      style={
        {
          "--normal-bg": "var(--popover)",
          "--normal-text": "var(--popover-foreground)",
          "--normal-border": "var(--border)",
          "--border-radius": "var(--radius)",
        } as React.CSSProperties
      }
      {...props}
    />
  );
};

export { Toaster };
