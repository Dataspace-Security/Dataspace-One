import * as React from "react";

type IconProps = React.SVGProps<SVGSVGElement> & { size?: number };

/** The Tux mark, `currentColor`, single path. */
export function OsLinux({ size = 16, ...props }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 16 16"
      fill="currentColor"
      aria-hidden="true"
      {...props}
    >
      <path d="M8 1.5c-1.8 0-3 1.5-3 3.5 0 1.2.3 2 .3 3.1 0 1.3-.9 2.1-.9 3.4 0 .9.4 1.5.4 2.2 0 .6-.3.8-.3 1.3 0 .5.4.7.4 1.2h6.6c0-.5.4-.7.4-1.2 0-.5-.3-.7-.3-1.3 0-.7.4-1.3.4-2.2 0-1.3-.9-2.1-.9-3.4 0-1.1.3-1.9.3-3.1 0-2-1.2-3.5-3-3.5Zm0 1.4c.5 0 .8.9.8 1.9s-.3 1.6-.5 1.6-.5-.4-.5-1.6.2-1.9.2-1.9Zm3.4.2c.4.1.6.9.6 1.8s-.3 1.4-.5 1.4c-.3 0-.5-.4-.5-1.5s0-1.8.4-1.7ZM4.5 4.4c.3 0 .3.7.3 1.7s-.2 1.5-.5 1.5c-.2 0-.5-.5-.5-1.5s.3-1.8.7-1.7ZM6 12.1c.7-.2 1.3.4 2 .4s1.3-.6 2-.4c.3.1.5.4.5.7H5.5c0-.3.2-.6.5-.7Z" />
    </svg>
  );
}
