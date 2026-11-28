import * as React from "react";

type IconProps = React.SVGProps<SVGSVGElement> & { size?: number };

/** The Apple mark, `currentColor`, single path. */
export function OsApple({ size = 16, ...props }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
      {...props}
    >
      <path d="M11.4 8.6c0-1.5 1.2-2.3 1.3-2.3-0.7-1-1.8-1.2-2.2-1.2-1-.1-1.9.5-2.4.5-.5 0-1.3-.5-2.1-.5-1.1 0-2.1.6-2.7 1.6-1.2 2-.3 4.9.3 6 .3.5.6 1.2 1.3 1.2.6 0 .8-.4 1.5-.4.7 0 .9.4 1.5.4.6 0 .9-.5 1.2-1 .4-.6.6-1.2.7-1.3.1-.1 1.3-.5 1.2-2-.1-1-.8-1.6-.9-1.6-.1 0 0-2.6.1-2.6Zm-1.5-4.9c.5-.7.9-1.7.8-2.7-.8 0-1.8.5-2.4 1.3-.5.6-.9 1.6-.8 2.6.9.1 1.8-.4 2.4-1.2Z" />
    </svg>
  );
}
