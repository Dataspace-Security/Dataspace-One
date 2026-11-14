# ADR-0007: Events land in PostgreSQL until volume justifies OpenSearch

**Status:** accepted; partly superseded by [ADR-0014](0014-storage-tiering-and-log-lake.md) · **Date:** 2026-09-10

## Context

[DATA_MODEL.md](../DATA_MODEL.md) §3 specifies OpenSearch for the raw event firehose and
PostgreSQL for incidents. That split is right at the scaling target — 50,000 endpoints per
tenant at 20 events/endpoint/hour is roughly 24 million events a day, which is not a
relational workload.

M1 is not that. The milestone's exit criterion is 100+ endpoints at one design partner for
four weeks: about 2,000 events an hour, or 48,000 a day. Three orders of magnitude below
the design point.

## Decision

Events are written to a PostgreSQL `events` table for M1. OpenSearch is deferred.

The ingest layer already has the shape needed to change this: `store.IngestEvent` is the
only write path, and `ListEvents` is the only read path.

## Consequences

- No OpenSearch in the development loop or the test suite. Every test that touches ingest
  already needs a database; it does not also need a search cluster and a second set of
  index lifecycle rules to keep in step with the schema.
- Incidents, events, and the audit log are in one database, so incident correlation is a
  transaction rather than a cross-store consistency problem. Getting that logic right
  against one store first is worth more than getting it approximately right against two.
- The private edition has one fewer thing for a customer to operate. That is a real
  benefit, not just a convenience — every additional stateful component is another
  argument in a bank's architecture review.
- Full-text search over event fields is not available. Nothing in M1 needs it; the console
  filters on device, incident, time, and channel, all of which are indexed columns.

**Cost, stated plainly:** this is a decision that gets harder to reverse the longer it
stands, because reporting and dashboards will be written against SQL. Two mitigations: the
store interface stays narrow, and the trigger below is a number rather than a feeling.

## When to revisit

Whichever comes first:

- Sustained ingest above **500 events/second**, or any tenant past **10 million events**.
- p99 event-query latency above **2 seconds** with the indexes in place.
- A committed requirement for full-text search or aggregation over event fields — the
  first customer asking for "show me every event mentioning this filename" is the signal.

At that point events move to OpenSearch with the retention rules already in
[DATA_MODEL.md](../DATA_MODEL.md) §3, and incidents stay in PostgreSQL where they belong.

## Update (ADR-0014)

`events` is now partitioned by month, an object store (local directory by default, S3
optional) exists, and an optional log-lake tier is built, all described in
[ADR-0014](0014-storage-tiering-and-log-lake.md) (UNVERIFIED: not yet built or run in CI).
The 500 events/second and 10-million-event triggers above now route to the lake first
rather than straight to OpenSearch. OpenSearch is still deferred and is not built; it would
sit behind the `lake.Source` seam.

## Alternative rejected

**Adopt OpenSearch now, before it is needed.** It is the documented end state, and building
against it from the start avoids a migration. Rejected because it front-loads operational
weight onto a milestone whose purpose is to find out whether the detection engine's
false-positive rate is acceptable. That question is answered with 100 endpoints, and the
work of running a search cluster does not help answer it.
