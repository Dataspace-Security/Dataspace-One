import { useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { UNSAFE_DataRouterContext, useBlocker } from "react-router-dom";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";

/**
 * A "leave without saving?" guard for a form with unsaved changes.
 *
 * It catches every way out:
 * - the browser's own leaving (reload, closing the tab, typing an address)
 *   through `beforeunload`, which shows the browser's own prompt;
 * - an in-app navigation (a sidebar click, the browser's Back) through the
 *   router's blocker, when the console runs under a data router (main.tsx);
 *   a change of query string on the same page (a step in the address) is
 *   not leaving and is never blocked;
 * - the form's own Cancel or back link, through `leave(action)`.
 *
 * The last two ask in the console's own confirm, which says what is lost.
 * `release()` stands the guard down for a navigation the form starts itself
 * after a save, so a save that leaves the page never asks.
 */
export interface LeaveGuard {
  /** Runs `action` at once when nothing is unsaved; otherwise asks first. */
  leave: (action: () => void) => void;
  /** No more asking: the changes were saved (or deliberately dropped). */
  release: () => void;
  /** The confirm and the router blocker; render it once inside the form. */
  element: ReactNode;
}

export function useLeaveGuard(dirty: boolean, what: string): LeaveGuard {
  const dirtyRef = useRef(dirty);
  const releasedRef = useRef(false);
  dirtyRef.current = dirty;
  const [pending, setPending] = useState<(() => void) | undefined>();

  // A new change after a release arms the guard again.
  useEffect(() => {
    if (dirty) releasedRef.current = false;
  }, [dirty]);

  useEffect(() => {
    if (!dirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (releasedRef.current) return;
      e.preventDefault();
      // Older browsers show their prompt only when returnValue is set.
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [dirty]);

  const shouldAsk = () => dirtyRef.current && !releasedRef.current;
  const dataRouter = useContext(UNSAFE_DataRouterContext);

  return {
    leave: (action) => {
      if (!shouldAsk()) {
        action();
        return;
      }
      setPending(() => action);
    },
    release: () => {
      releasedRef.current = true;
    },
    element: (
      <>
        {dataRouter ? (
          <RouterBlocker shouldAsk={shouldAsk} what={what} />
        ) : null}
        <LeaveConfirm
          open={pending !== undefined}
          what={what}
          onStay={() => setPending(undefined)}
          onLeave={() => {
            const action = pending;
            setPending(undefined);
            releasedRef.current = true;
            action?.();
          }}
        />
      </>
    ),
  };
}

/** Blocks an in-app navigation to another page while there are unsaved
 *  changes, and asks. Rendered only under a data router: useBlocker needs
 *  one. */
function RouterBlocker({
  shouldAsk,
  what,
}: {
  shouldAsk: () => boolean;
  what: string;
}) {
  const blocker = useBlocker(
    ({ currentLocation, nextLocation }) =>
      shouldAsk() && currentLocation.pathname !== nextLocation.pathname,
  );
  return (
    <LeaveConfirm
      open={blocker.state === "blocked"}
      what={what}
      onStay={() => blocker.reset?.()}
      onLeave={() => blocker.proceed?.()}
    />
  );
}

function LeaveConfirm({
  open,
  what,
  onStay,
  onLeave,
}: {
  open: boolean;
  what: string;
  onStay: () => void;
  onLeave: () => void;
}) {
  // Leave closes the dialog too; that close must not also count as Stay,
  // or a blocked navigation would be reset just after it proceeded.
  const leaving = useRef(false);
  return (
    <AlertDialog
      open={open}
      onOpenChange={(next) => {
        if (!next && !leaving.current) onStay();
        leaving.current = false;
      }}
    >
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Leave without saving?</AlertDialogTitle>
          <AlertDialogDescription>
            Your changes to {what} are not saved. Leaving discards them, and
            they cannot be got back.
          </AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Stay and keep editing</AlertDialogCancel>
          <AlertDialogAction
            variant="destructive"
            onClick={() => {
              leaving.current = true;
              onLeave();
            }}
          >
            Leave without saving
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
