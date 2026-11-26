-- Who on an isolated device can still reach the control plane and its proxy.
--
-- # The gap this closes
--
-- An isolated device keeps one path out: to the control plane, directly or
-- through the corporate proxy the agent rides, so a release can reach it.
-- Until now that path was open to every program on the device, and a proxy
-- open to every program is the whole internet. The agent now keeps it for
-- itself as tightly as each firewall allows -- its own systemd service on
-- Linux, root's sockets on macOS (and on Linux where no service cgroup can
-- be matched), every program on Windows, whose firewall cannot exempt one
-- program from a block rule -- and reports which (protocol.IsolationScope).
-- The console shows anything wider than the agent, so a device is never
-- shown as cut off while a browser on it can still go out through the proxy.
--
-- # Shape
--
-- One of 'agent', 'root', 'account', 'all'; null for an isolation applied by
-- an agent that predates the report, which the console shows as unknown
-- rather than guessing. Written with each "applied" report, including a
-- re-apply whose scope moved.

alter table device_isolations
    add column control_path_scope text
        constraint device_isolations_control_path_scope_check
            check (control_path_scope in ('agent', 'root', 'account', 'all'));
