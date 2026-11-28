import * as React from "react";

type IconProps = React.SVGProps<SVGSVGElement> & { size?: number };

/** The Windows mark, `currentColor`, single path. */
export function OsWindows({ size = 16, ...props }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
      {...props}
    >
      <path d="M1.5 3.4 7 2.5v4.4H1.5V3.4Zm.4 9.1 5.1.9V10H1.9v2.5ZM7.6 2.3l6-.9v5.5h-6V2.3Zm5.9 11.4-6-.9V10h6v3.7Z" />
    </svg>
  );
}
