-- Which device the data went to, not just that it went somewhere.
--
-- # What was already there and what was missing
--
-- `events.destination_kind` and `events.destination_detail` have existed since
-- 0005. The detail column is a single text field that ingest fills with the
-- first non-empty of domain, serial, path, volume -- so a USB copy stored a
-- serial, a webmail upload stored a hostname, and nothing recorded which of
-- those a given row held beyond the kind beside it.
--
-- The vendor and product ids had nowhere to go at all. The wire protocol has
-- carried `destination.vid` and `destination.pid` since it was written and the
-- endpoint now collects them, but ingest had no column to put them in.
--
-- # Why they are worth their own columns
--
-- A serial is optional. The USB specification makes the serial string
-- descriptor optional and cheap controllers omit it, so for a large share of
-- real devices the serial is empty and the vendor and product are the only
-- identity there is. Folding them into destination_detail would have made
-- "SanDisk 0781:5583" a string, and a string is not something a console can
-- group by or a SIEM rule can match on.
--
-- Separate columns also make the fleet question answerable: "how many distinct
-- devices from vendors we never approved received restricted data last month"
-- is a group-by on two columns, and an unparseable text field cannot answer it.
--
-- # Shape
--
-- Four lowercase hex digits, no "0x", enforced here rather than trusted. Ingest
-- normalises through protocol.NormaliseUSBID and a well-behaved agent sends
-- exactly that; the constraint is what makes the column readable by anything
-- that did not go through ingest -- a backfill, a support script, a future
-- importer. Null means "not a USB destination, or the device did not say".
alter table events
    add column destination_vid text
        constraint events_destination_vid_check
        check (destination_vid ~ '^[0-9a-f]{4}$'),

    add column destination_pid text
        constraint events_destination_pid_check
        check (destination_pid ~ '^[0-9a-f]{4}$');

-- The index exists for one question -- "everything that went to this vendor's
-- devices" -- and is partial because the rows that have a vendor at all are a
-- minority of events. A full index would carry every browser upload and every
-- local copy for no reader.
create index events_destination_vendor_idx
    on events (tenant_id, destination_vid, occurred_at desc)
    where destination_vid is not null;
