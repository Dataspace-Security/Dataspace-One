-- Network discovery from a designated agent (PRD 33). An administrator marks
-- devices as network observers; such an agent reports the neighbours its own
-- operating system already knows (the ARP / neighbour table) with their
-- reverse-DNS names. Passive: nothing is scanned or probed. Neighbours that
-- are enrolled devices (by reported address or name) are left out; the rest
-- join the estate as discovered machines from the source 'network'.
alter table devices add column network_observer boolean not null default false;
