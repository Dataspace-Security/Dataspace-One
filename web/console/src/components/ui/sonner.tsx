import {
  CircleCheckIcon,
  InfoIcon,
  Loader2Icon,
  OctagonXIcon,
  TriangleAlertIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Toaster as Sonner, type ToasterProps } from "sonner";
import { useThemeStore } from "@/store/theme";

/** RESPONSIVE §6: toasts sit bottom-right on desktop, top-centre on a
 *  phone (< 768 px). Followed live, so rotating a tablet moves them. */
const PHONE = "(max-width: 767.98px)";
function usePhone(): boolean {
  const [phone, setPhone] = useState(
    () => typeof matchMedia === "function" && matchMedia(PHONE).matches,
  );
  useEffect(() => {
    if (typeof matchMedia !== "function") return;
    const mq = matchMedia(PHONE);
    const on = () => setPhone(mq.matches);
    on();
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, []);
  return phone;
}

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
  const phone = usePhone();

  return (
    <Sonner
      theme={sonnerTheme as ToasterProps["theme"]}
      position={phone ? "top-center" : "bottom-right"}
      className="toaster group"
      // The mockup's .toast: 12 px radius and a soft 0 12px 30px -10px lift.
      toastOptions={{
        style: { boxShadow: "0 12px 30px -10px rgba(0, 0, 0, 0.25)" },
      }}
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
          "--border-radius": "12px",
        } as React.CSSProperties
      }
      {...props}
    />
  );
};

export { Toaster };
