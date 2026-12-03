-- How many times devices at a site were sent to that site's origin.
-- Peer cache stays off until this is at least one, and this column does
-- not by itself serve package bytes from a peer.

alter table patch_distribution_points
    add column fetches bigint not null default 0;
