# Build order

Sequenced by risk and by what makes the product sellable, not by the architecture diagram's
reading order. Each milestone ends in something demonstrable.

## Platform merge (Dataspace One)

The offline patcher has been merged into Dataspace One as a second product across Phases
1-7: rename and absorb, primitives, patch domain on Postgres + RLS, commercial core,
superadmin plane, agent and console wiring, and packaging / deploy / docs. The separate
patcher server, agent and CLI are deleted; the platform has four binaries (`dssone-server`,
`dssone-agent`, `dssonectl`, `dssone-browser-host`). Decisions:
[ADR-0010](adr/0010-patch-domain-on-postgres-rls.md),
[ADR-0011](adr/0011-one-agent-two-capabilities.md),
[ADR-0012](adr/0012-per-endpoint-feature-entitlement.md),
[ADR-0013](adr/0013-dssone-naming.md).

**The whole merge is UNVERIFIED on real infrastructure, pending CI** (`go build ./...`,
`go vet ./...`, `go test ./deploy`, `CI=1 go test -race -count=1 ./...`, manifest parsing
and the MSI build). The Phase-6 acquisition-zone Authenticode re-homing remains DEFERRED
(see M0).

## Status, December 2026

The PRD gap audit's items are closed item by item in [PRD_GAP_AUDIT.md](PRD_GAP_AUDIT.md)
(each with its commit); the catalogue counts are in [FEATURES.md](FEATURES.md). What is
genuinely left is not missing code so much as work that needs someone outside the codebase:

- [!] **Microsoft signing** of the Windows minifilter (filter altitude, EV certificate,
      attestation signing) and of the installers. The driver builds in CI; until it is
      signed, Windows file, USB, Bluetooth and messaging channels are monitor-only.
- [!] **Apple signing** of the macOS Endpoint Security extension (ES entitlement, Developer
      ID, notarisation). Same consequence on macOS.
- [ ] **Certifications and an independent penetration test.**
- [ ] **Live-tenant verification** of the connectors: Microsoft 365, Google Drive, Dropbox,
      Box, Defender, CrowdStrike, SentinelOne, vCenter, Proxmox, network devices, cloud
      providers, registries and clusters. Each is tested against a fake of the vendor's API.
- [ ] **A 100,000-endpoint load test**, soak and chaos tests (sizing is a model today).
- [ ] **Real-fleet runs** of the Windows and macOS paths and of the Intune, GPO/SCCM and Jamf
      routes.
- [ ] Product gaps still open: macOS OS updates through MDM, rights management for files sent
      outside the workspace, MySQL and SQL Server connectors, VDI controls, region failover,
      edition-driven entitlements, and the API-only settings listed in
      [web/site/docs-src/not-built.md](../web/site/docs-src/not-built.md).

The milestones below are the original build order, kept as history; lines that the
December work closed are marked.

## M0 — Foundations (start now, runs in parallel with everything)

Two items here have **external lead times measured in months**. They are the first thing to
start and they are not engineering work:

- [ ] **Apply for the Apple Endpoint Security entitlement.** Approval is discretionary and
      slow. Until it lands, macOS enforcement is impossible — not hard, impossible.
- [ ] **Procure an EV code-signing certificate** and start the Windows driver attestation
      signing process. Unsigned kernel drivers do not load.
- [x] **CI and reproducible builds with artifact provenance** — `.github/workflows/`,
      `make release`, `make verify-reproducible`. Every gate the repo already had now runs
      on every change; releases are byte-identical from any directory and carry a signed
      SLSA attestation. **Signing is the exception**: Authenticode needs the EV certificate
      above, so the Windows agent ships unsigned until that arrives. See
      [ADR-0009](adr/0009-build-integrity.md), which also names what is still missing.
      **Still DEFERRED:** the Phase-6 acquisition-zone Authenticode re-homing (signing the
      merged platform's Windows binaries under the new identity) has not been done; it
      depends on the same EV certificate. See ADR-0009 and
      `.agents/tasks/phase6-agent-console-wiring/report.md`.
- [x] The cross-tenant isolation test suite (before the first API handler) —
      `internal/server/store/isolation_test.go`, `make test-isolation`.
      `TestEveryTenantScopedTableForcesRLS` reads the catalogue rather than a list, so a new
      table without a forced policy fails the build; it has caught one on four separate
      commits since.
- [x] **A labelled test corpus for detection accuracy measurement** —
      `internal/detection/corpus`, `make accuracy`. 26 documents written to look like what
      sits on a bank endpoint, with ground truth per detector and per label. It found seven
      real defects on its first run, including negative context matching as a substring
      ("contest", "self-attested") and silently dropping real matches. Measured numbers and
      the residual false-positive sources are in DETECTION.md §3.

## M1 — Visibility (the first sellable thing)

**Windows only. Monitor only. No kernel driver.** User-mode collectors: file activity via
`ReadDirectoryChangesW`/USN journal, USB via WMI/SetupAPI, clipboard, print spooler,
process. This is genuinely useful on its own — "show me where our sensitive data is and
where it's going" sells, and it sells without the risk of blocking anything.

- [x] Control plane: tenancy, RBAC, device enrollment + mTLS
- [x] **Device revocation and retirement** -- `internal/server/store/lifecycle.go`,
      `internal/server/api/lifecycle.go`, the Devices page. The mTLS path already refused a
      revoked certificate and the store could already set `revoked_at`; there was no
      endpoint, no console control and no command, so the answer to "a laptop was stolen"
      was "wait thirty days for the certificate to expire".
      - Two operations, not one. Revoking cuts off the current credential and the machine
        may re-enroll -- the suspected-key-compromise case. Retiring also blocks the machine
        id, because enrollment upserts on `(tenant, machine_id)` and anyone holding a live
        token, including whoever has the laptop, could otherwise walk it back in with a
        fresh certificate. Conflating them means either a key reissue blocks a machine IT
        still owns or a stolen laptop re-enrolls.
      - Retiring revokes in the same transaction. Retired-but-still-authenticating is up to
        thirty days of the access the operator just tried to stop.
      - Reinstating does not un-revoke. The machine enrolls afresh; the old serial stays
        revoked, which is the only version of the audit trail that is true.
      - Retired devices leave the fleet counts and the rollout ring counts. A machine that
        will never report again would otherwise drag "devices reporting" down for ever, and
        promotion is gated on that ratio.
      - The request path revokes through a column grant on `device_certificates` rather
        than the system role, so the tenant boundary stays underneath an operation an admin
        can trigger.
- [x] Detection engine: Indian identifier set + technical secrets, with the confidence model
- [x] Classification and labels *(detection-derived; explicit file labels pending)*
- [x] Audit log with hash chaining
- [x] **Key encryption key verified at startup** -- `internal/server/deploykey`,
      `0020_deployment_key.sql`. One KEK seals every secret the platform holds at rest and
      it arrives as an environment variable; nothing compared it against what the stored
      ciphertext was actually sealed under. Started with the wrong key the control plane
      came up healthy, issued enrollment tokens, and failed a bundle publish with an opaque
      "internal error" -- opaque on purpose, so an attacker with database access cannot
      tell whether they guessed the key, which is exactly why the operator could not tell
      either.
      - The quiet failure is the bad one. Sealing keeps working, so a tenant provisioned
        after the swap gets a CA under the new key and the database ends up half openable
        by one key and half by the other, with no row saying which. No single key recovers
        it. Permanent, silent loss from a typo in a deployment variable.
      - A sealed canary, not a hash of the key: the check is "can this sealer read what
        sealed the data", which a KMS-backed sealer can answer as well as a local one, and
        which also catches a right key with a wrong cipher or key version. The truncated
        fingerprint beside it is diagnostic -- eight bytes of a domain-separated digest
        over 256 random bits is safe to log, and naming both keys turns an outage into a
        two-minute fix.
      - Refuses to start rather than warning. Every minute on the wrong key seals more data
        nothing can read. `-accept-kek-change` is the deliberate escape for a key that is
        genuinely lost; it stamps the database so "why can nothing decrypt" has an answer
        long after the person who ran it has gone, and the Compliance Center reports it as
        a permanent gap.
      - Establishing the record is an insert, not an upsert. Two replicas starting together
        both find nothing; the loser must re-read and verify rather than assume, or a
        replica holding the wrong key silently claims a database the right one just
        established.
- [x] Policy authoring, versioning, and simulation against replayed events
- [x] Policy compilation, signing, and long-poll distribution
- [x] Device quarantine sweep
- [x] Event ingest, dedupe, incident correlation, risk scoring
      *(PostgreSQL for now; OpenSearch deferred, see ADR-0007)*
- [x] Agent: collectors, decision loop, spool, sync, heartbeat, policy cache
      *(Windows collectors compile and vet; not yet run on Windows — see docs/AGENT.md)*
- [x] **Event search and paging** -- `store.EventFilter`, `GET /api/v1/events`, the Events
      page. The page showed the most recent 200 events and nothing else: no channel, no
      verdict, no user, no path, no date range. At a hundred endpoints "did anything leave
      on a USB stick last Tuesday" was unanswerable in the product, which makes the main
      analyst surface a firehose rather than a tool.
      - Every filter is a bound parameter in one statement, never a WHERE clause assembled
        from whichever filters are set -- a search box that builds SQL is how an injection
        arrives, and a statement per combination defeats the plan cache on the busiest read
        in the product.
      - The path search uses `position()` rather than an `ILIKE` pattern, so `%` and `_` are
        searched for literally. Somebody pasting a Windows path means the path.
      - Keyset paging on `occurred_at`, not `OFFSET`: agents report continuously into the
        head of the list, and an offset would repeat rows the analyst had already read.
        Only a full page carries a cursor, so its absence means the end.
      - Channel and verdict validate against the ingest allowlists and 400 on anything else.
        A typo that returns an empty list is how somebody concludes nothing happened -- and
        `TestTheConsoleFilterOffersOnlyRealChannels` reads the console's own dropdown
        constants and fails if they drift from what the server accepts in either direction.
- [x] Console: dashboard, incidents, events, devices, enrollment, bundles
      *(cookie sessions; the sign-in credential is still the dev token)*
- [x] IdP-backed authentication (OIDC) for the console
- [x] **Working hours are now configurable** -- `internal/server/api/workinghours.go`,
      `GET`/`PUT /api/v1/working-hours`, a Working hours card on the Compliance page.
      `SetWorkingHours` existed, validated, and had no caller, so every tenant was
      permanently on the shipped default of 09:00-19:00 Monday to Friday, India time --
      ingest already read the stored value correctly, so a bank working alternate
      Saturdays was getting "outside working hours" risk points on every event of a
      normal working day, and one in a different timezone was getting them all day.
      Found by auditing store methods with no production caller, the same way the
      retention sweep and device revocation were.
      - Readable by every role, admin-only to change -- the same split `/api/v1/retention`
        already draws, and for the same reason: this explains a number an analyst or
        auditor already reads, but it reweighs every future event for the whole tenant,
        not a per-analyst preference.
      - **Validated twice, deliberately.** `SetWorkingHours`'s own checks (a start at or
        after the end would make every hour of every day count as outside, quietly adding
        points to every event) are the invariant the row must never violate however it is
        written; the handler repeats the same three checks first so a malformed request
        gets 400 rather than 500, and anything `SetWorkingHours` still rejects past that
        point can only be the database refusing a well-formed write.
      - Lives on the Compliance page next to Retention, not a new settings page -- a
        tenant-wide setting an auditor and an admin both have reason to read belongs where
        "what does this deployment do and why" already lives.
      - Tested end to end: role gating, a partial body leaving the other fields alone,
        every rejected shape, the audit entry recording both the old and new value, and
        tenant scoping.
- [x] **Device groups can now be created** -- `GET`/`POST /api/v1/device-groups`,
      the Enrollment and Bundles pages. `CreateDeviceGroup` had no caller either.
      Groups already threaded through enrollment tokens, per-group policy bundles and the
      agent's policy fetch -- `POST /api/v1/enrollment-tokens` and
      `POST /api/v1/bundles/publish` had both accepted a `device_group_id` since they were
      written -- so "publish this bundle to the branch laptops only" was built end to end
      and unreachable: there was no way to make a group to publish it to.
      - Listing is readable by every role; creating is admin-only and audited, the same
        class of action as minting an enrollment token.
      - **The other end of the same gap, closed alongside it:** the token creation
        response and the token list did not carry `device_group_id` either, so a token
        made with one had no way to show it back. Fixed in the same change rather than
        left as a second finding, since a feature that can scope a token to a group but
        never displays which group is the same "declared and fed by nothing" shape as the
        gap this entry is about.
      - Membership is decided once, at enrollment, by which token a device used -- there
        is no endpoint that moves an already-enrolled device between groups, and none was
        added here.
      - Console: an inline "make a new group" control next to the enrollment-token form,
        a group picker on both that form and the Bundles publish action, and group names
        shown in place of the bare "device group" the Bundles page used to print.
      - Tested end to end: role gating on both endpoints, tenant scoping, the audit
        entry, and that a group made through this endpoint is one an enrollment token and
        a bundle publish actually accept and report back.
- [x] **Control-plane metrics** -- `internal/server/metrics`, `dssone-server -metrics-addr`.
      The exit criterion for this milestone is a hundred endpoints running for four weeks
      at a design partner, and the only observability the control plane had was `/healthz`
      and a database ping. You cannot operate what you cannot see.
      - Hand-rolled Prometheus text format rather than `prometheus/client_golang`: the wire
        contract is one line per series, and the alternative brings protobuf and procfs
        into a repository with eight direct dependencies. Same reasoning as CSV over PDF in
        the Compliance Center.
      - **No tenant in any label, enforced rather than documented.** The registry refuses
        `tenant`, `device_id`, `email` and their relatives, refuses any value shaped like a
        UUID, and panics rather than returning an error nobody checks. Cardinality is the
        smaller reason; the larger one is that a scrape is an infrastructure surface and
        `requests_total{tenant=...}` hands over the customer list.
      - The `route` label is the ServeMux pattern, not the path. Getting this wrong is how a
        metrics endpoint becomes the thing that falls over.
      - Worker heartbeats for retention, quarantine and the compliance snapshot, because
        this codebase has already shipped two background jobs that never ran and nothing
        noticed. `time() - dssone_worker_last_run_timestamp_seconds > 86400` is the alert.
      - Its own listener, never the console's or the agent's: there is no authentication on
        `/metrics`, so exposing it is a deliberate act and it is off by default.
      - **Not covered:** the static console file handler, and per-route metrics for a
        deployment serving the console from the same port -- those requests never reach the
        API mux. Domain counters for ingest and enrolment are read off the agent listener's
        route series rather than instrumented separately.
- [x] **Enforcement capability is visible** -- `0024_enforcement_health.sql`,
      `store.EnforcementState`, the `enforcement_capable` probe, the Devices Mode column,
      a rollout promotion gate. Found by auditing the wire protocol for fields nothing
      reads: the agent had always reported `shim_healthy`, `spool_bytes` and
      `uptime_seconds`, and the heartbeat handler built its `store.DeviceHealth` without
      them. Computed on the endpoint, serialised, sent over mTLS, dropped at the door.
      - **The one that matters is the shim.** Enforcement runs through a kernel shim and
        the agent fails open when nothing is attached (ADR-0004) -- correctly, because a
        DLP product that wedges a bank's endpoints is worse than one that misses a copy.
        The consequence is that a device in enforce mode with no shim is indistinguishable
        in the console from one that is enforcing: same mode, same heartbeat, same green
        row, blocks nothing.
      - Meanwhile the Compliance Center said, on a page a compliance officer signs off,
        "enforcement is enabled; agents in enforce mode apply verdicts". It knew the kill
        switch was not thrown. It had no idea whether one endpoint could apply anything.
        That sentence is now about the kill switch and points at `enforcement_capable`,
        which reads the shim health and can answer.
      - **The rollout gate the agent already believed existed.** `verdict.Server.ShimAttached`
        has carried the comment "it is a promotion gate" since it was written, and it was
        not one -- the promoter advanced bundles on crash and timeout rates alone. A ring
        set to enforce whose shims are detached has soaked without testing enforcement at
        all: nothing was blocked, so nothing could go wrong while blocking, and the clean
        rates prove nothing. Now a floor of 80%, not 100%, because a laptop in a drawer
        must not stall a fleet.
      - Monitor mode is never counted as a failure to enforce. It has no driver by design,
        and marking it a gap would put a permanent red row on every deployment in the
        milestone this product currently ships -- which is how a compliance page teaches
        people to ignore it.
      - **Three separate coverage gaps, all found by mutation testing**, all the same
        shape: the store tests passed with the handler dropping fields, the probe tests
        passed with its entire gap branch deleted, and the rollout gate had no test until
        one was written. The defect being fixed was a wiring layer with no tests, and the
        first draft of the fix had the same hole.
- [x] **A bad renewal can no longer disconnect an endpoint** -- `internal/agent/client/renewal.go`.
      Found by the same audit as the entry above, one field along: `Identity.CAPEM` was
      written at enrollment, its comment said it was "kept so the agent can verify its own
      chain after a renewal", and nothing ever read it.
      - Renewal builds the agent's only credential out of whatever the response contains.
        It did not parse the certificate, did not check it against the key it had just
        generated, did not check it chained to anything -- and `Agent.renew` wrote that to
        disk **before** building a client from it. A response carrying a certificate for a
        different key therefore destroyed a working credential and failed afterwards.
      - The delay is what makes it serious. The running process survives on its in-memory
        client, so nothing looks wrong; the machine is disconnected at the next reboot,
        long enough after the fact that nobody connects the two events. And renewal is
        itself an mTLS call, so the endpoint cannot renew its way out: recovery is a person
        at the keyboard, on every affected machine.
      - Two fixes, and the second is the one that generalises. The certificate is now
        checked -- key match, validity window, chain to the pinned authority -- and the
        credential is not written until a client has been built from it. Whatever the
        checks fail to anticipate, something that cannot construct a client never reaches
        the disk.
      - A rotated tenant CA is accepted and reported rather than refused. Tenant CAs carry
        an expiry like anything else, and there is no root above one, so the agent cannot
        tell a legitimate rotation from a hostile re-pin by cryptography. What it can do is
        log it. The bundle signing key is still never re-pinned by a renewal.
      - Mutation testing found the expiry check was redundant while a CA is pinned --
        `x509.Verify` checks validity itself -- and load-bearing only on the unpinned path
        an older agent takes. The test now covers both, and says which one is doing the work.
- [x] **Standalone agent deployment: one command per endpoint** -- `internal/agent/service`,
      `cmd/dssone-agent` install/uninstall, `deploy/msi`, `scripts/build-release.sh`.
      - **The agent forgot where it enrolled.** The control plane address was a flag on
        `enroll` and was then discarded, so `run` demanded it again -- meaning any service
        definition had to carry a second copy of the URL, and the symptom of the two
        disagreeing is an endpoint that starts, talks to nowhere, and looks healthy doing
        it. Enrollment now writes it beside the identity and `run` needs no arguments.
      - The **token is deliberately not persisted**: it is spent at enrollment and is a
        credential for adding *more* devices to the tenant, on the machine most likely to
        be stolen.
      - `install` is one command because an installer gets one unattended chance, and it is
        **re-runnable** -- a run that enrolled and then failed to register the service is
        fixed by running it again. That is the opposite of what bare `enroll` does, on
        purpose: re-enrolling supersedes a device certificate, which is a thing to refuse
        by accident and allow when an installer is retrying.
      - `uninstall` keeps the identity unless `-purge`. A reinstall that enrolled as a new
        device would take a second licence seat and orphan the old device's history.
      - **Generation split from registration**, as with the USB identity before it. The
        plist and unit text are pure and tested -- including against macOS.s own parser,
        which accepts the generated plist and round-trips paths containing `&`, `<` and
        spaces. launchd does not report a malformed plist, it ignores the file, and the
        service then silently never registers.
      - Agent release builds for macOS and Linux as well as Windows, with the difference
        stated rather than implied: those two run the portable collectors and no shim.
      - Six mutations. One survived and exposed that nothing tested the wiring between
        enrollment and its config file -- the product failed correctly, no test noticed.
      - **The MSI builds, and building it found a real defect.** wixl implements a subset
        of WiX and is quiet about the rest: the first version used WixQuietExec and built
        cleanly into a package whose Binary table was empty, so every install would have
        failed at the point of running the custom action. `msiinfo` found it; the green
        exit code did not. It is plain MSI now -- no extension library, so nothing can be
        missing -- and the build script asserts the package rather than trusting wixl:
        self-contained custom actions, the token in MsiHiddenProperties, an x64 template.
        All three assertions were mutation-tested.
      - Also found by inspecting rather than trusting: the package was being built with the
        default Intel template while installing a 64-bit binary into ProgramFiles64Folder,
        which Windows redirects to Program Files (x86).
      - **The console hands over a command that runs.** The Enrollment page showed the
        token and, directly beneath it, `dssone-agent enroll -server <url> -token <token>`
        with both in angle brackets -- on the screen whose own heading says the value will
        not be shown again. An administrator copied a secret, copied a command, and pasted
        one into the other by hand. It now prints the MSI, Windows and Unix commands with
        the real token and address in them.
      - The address comes from a new `-agent-url`, not from the listener's bind address:
        behind NAT, a load balancer or split-horizon DNS those are different strings. When
        it is unset the page keeps the placeholder and says so, because a command built
        from a guessed hostname is one an operator pushes to five hundred machines.
      - **Not done, and it is the important part.** The three service registrations compile
        and vet and have never been executed, and the MSI has never been installed. The
        Windows path is the consequential gap: an installer that reports success while
        registering nothing leaves a fleet nobody is protecting. First thing to check on a
        real machine is whether [SERVER] and [TOKEN] substitute into a deferred custom
        action's ExeCommand.
- [x] **The agent that stopped verifying, and the comment that said it could not** --
      `0027_insecure_transport.sql`, `cmd/dssone-agent`, `console/src/pages/Devices.tsx`.
      - `config.InsecureSkipVerify` carried, from the day it was written: *"Development
        only; the agent refuses to start with it set outside a dev build."* Nothing
        implemented it. The phrase "dev build" appeared nowhere else in the repository.
      - **I made it worse before I found it.** The previous unit taught enrolment to
        persist the agent's settings so the service could run with no arguments. That is
        the right design, and it turns a development shortcut into a permanent condition:
        typed once during a hurried pilot, written to config.json, carried through every
        restart, mentioned again by nothing.
      - **Precise about the exposure**, because "insecure" invites both panic and
        shrugging. Policy is safe -- bundles are verified against the Ed25519 key pinned
        at enrolment, so no rule can be installed or rolled back. Two things are not:
        event uploads go to whoever answers, and the heartbeat response carries the
        enforcement kill switch, so whoever answers it can turn enforcement off while the
        console shows the device enforcing.
      - A release build now **refuses**; a development build **warns on every start**, not
        just the one where the flag was typed. The build's own stamped version is the
        signal, which is a guard against a mistake rather than an adversary -- and the
        mistake is the thing that actually happens.
      - **Reported on every heartbeat**, so the fleet is visible without reading
        config.json on each machine. Surfaced as a banner rather than a column, because
        the last unit recorded that the Devices table is 98px over budget and the next
        column should not be added.
      - The flag is a snapshot, not a latch: a device that is fixed stops reporting it.
        An alarm nobody can clear is an alarm people learn to dismiss.
      - Six mutations. One survived: deleting the agent's *reporting* of the flag broke
        nothing, because the handler and store were tested and the agent side was not --
        the same gap as the discard counter two units ago. It is covered end to end now.
      - **Now evidenced in the Compliance Center** by `transport_verified`; see below.
- [x] **The agent listener guards its own routes** -- `server/agentapi/server.go`,
      `routes_test.go`. Found by sweeping comments that assert a guarantee, which is the
      audit that produced the previous two units.
      - `TLSConfig` has said since it was written that "every route except enrollment
        refuses to run without one". True, and checked by nothing: `/heartbeat` had a
        test, the other four did not, and a route added without `requireDevice` would
        have passed the entire suite. An unauthenticated route on this listener is
        reachable by anything that can route to the control plane.
      - Routes are a **table** now, not a sequence of mux calls, so the property is
        something a test can read. An entry either sets `Anonymous` or it is
        authenticated -- there is no third state to leave out by accident -- and the test
        enumerates rather than listing, so a route added tomorrow is covered that day.
      - **A mutation survived, and the reason is the finding.** Deleting the
        `requireDevice` wrapper does not fail the test: every handler independently pulls
        the device from the request context and refuses the same way. That is defence in
        depth rather than redundancy, and the outcome -- an anonymous caller cannot make
        any route do anything -- survives either layer being removed. The test comment now
        says exactly that instead of claiming to check the wrapping.
      - Three mutations otherwise caught: a route marked anonymous, a route in the table
        and never registered, and register skipping one.
- [x] **`transport_verified`: the Compliance Center evidences who the endpoints trust** --
      `compliance/probes.go`, `store/delivery.go`. Closes the gap the previous unit named.
      - Gap when any live endpoint reports that it is not verifying this control plane.
        No tolerance band -- there is no share of a bank's fleet that may skip checking
        who it reports to -- but unlike `fleet_delivery` this gap **closes**: re-enrol the
        machine and it clears on the next heartbeat. It is a condition to fix, not a loss
        already taken, and a probe that could never return to satisfied is one an operator
        stops acting on.
      - **Attached to one control, deliberately.** DPDP s.8(4), reasonable security
        safeguards: telemetry describing where a tenant's personal data lives going to
        whoever answers is squarely that. Not attached to PCI 4.2.1 "Protect PAN in
        transmission", which is about the customer's card data leaving an endpoint rather
        than about our own uplink -- stretching it to cover this would be exactly the
        overclaim these probes keep being written to remove. The page shows it unblocking
        one control, which is the honest number.
      - The summary says what an unverified endpoint costs rather than reporting a
        setting, and a test asserts it: a finding that reads as a configuration nit gets
        triaged like one.
      - Three mutations, all caught -- the third by an existing guard,
        `TestEveryProbeIsCitedByAControl`, which catches a probe orphaned from every
        framework.
- [x] **A "current" inventory that never looked at the date** -- `compliance/probes.go`,
      `store/discovery.go`. Found by sweeping columns that are written and never read
      back, which is the audit that produced the destination and spool work.
      - `data_inventory_current` asks "Is there a **current** inventory of sensitive data
        at rest?" and answered it by counting files: any number above zero was satisfied.
        An inventory assembled once during a pilot evidenced "we know where our data is"
        indefinitely, while the files it named were moved, deleted and multiplied for a
        year.
      - `InventoryFreshness` was declared for exactly that, with a comment saying so, and
        referenced by nothing but its own declaration. The probe now uses it, and dates
        the inventory from the newest **completed scan** rather than from a finding: a
        scan that ran and found nothing is still evidence of currency, and dating it from
        findings would call a clean estate stale.
      - **`discovery_running`** is the companion, and catches the partial failure the
        totals hide: a fleet where scanning died on forty of fifty endpoints still has a
        current inventory -- of the ten that kept working. `devices.last_scan_at` has been
        written since 0011 and read by nothing, so this was a question the control plane
        held the answer to and could not be asked.
      - **"Never scanned" is not treated as a failure**, and that is the careful part.
        Discovery is a per-tenant agent setting (`config.ScanDisabled`) the control plane
        cannot see, so a machine that never scanned may be one deliberately configured not
        to. A gap the tenant cannot close is one they learn to dismiss. A fleet where
        *nothing* has ever scanned reports `manual` -- the probe cannot tell "switched
        off" from "never worked" and says which, rather than picking one.
      - Four mutations, all caught.
- [x] **The device operation with no button** -- `console/src/pages/Devices.tsx`,
      `api/console_reach_test.go`. Found by sweeping console API methods nothing calls,
      which is the client-side mirror of the audits that produced the last several units.
      - `POST /api/v1/devices/{id}/revoke-certificates` is admin-gated, audited, demands
        a written reason, and `docs/AGENT_PROTOCOL.md` documents it as one of three
        distinct ways to take a device out of service. The console had no button for it.
      - **The consequence is a false audit record, not a missing convenience.** The only
        reachable option was Retire, which blocks the machine id from enrolling and writes
        `device.retire` with whatever reason was typed. An administrator who suspected a
        stolen key on a laptop still in the branch had to record "retired: suspected key
        compromise" for a machine that was never gone -- and retirement demands a reason
        precisely because somebody later has to know what was believed at the time.
      - Verified end to end: the operation now records `device.revoke_certificates` with
        its own reason, one certificate revoked, and the device still active.
      - **The guard found a second thing while being written.** It asks whether every
        mutating device route on the server is called from somewhere in the console, and
        immediately flagged `ring`, which I had not listed. Two mutations caught: a
        console call rewired to the wrong method, and a new server route nobody accounts
        for.
      - Also unreachable and left alone: `api.verifyAudit`. The capability is not missing
        -- the Compliance page runs the same check through `audit_chain_intact` on every
        load -- so a second path to it would be the drift risk these units keep removing.
- [x] **Four errors that described controls the product does not have** --
      `internal/audit/declared_errors_test.go`, `enrollment/service.go`,
      `browser/protocol.go`, `policycache/cache.go`, `rollout/rollout.go`. The last
      sweep in this series: exported error sentinels nothing ever returns.
      - The one that matters is `enrollment.ErrDeviceQuarantine`, sitting fifth in the
        block that lists how an agent's certificate fails to authenticate it. The other
        four are returned by `Authenticate`. That one was returned by nothing, anywhere.
        Read as a list -- which is how anyone deciding what this product does with a
        quarantined device reads it -- it says a quarantined device is turned away at the
        door. It is not. Quarantine is deliberately an alert that a machine has gone
        silent, the console says so, and the declaration asserted a security control we
        had chosen not to build.
      - `browser.ErrUnsupported` is the one with a live consequence. The agent branched on
        it -- *"no browser channel on this platform; web uploads are not inspected"*, at
        Info -- and neither `Listen` returns it, on either side of the only build tag
        there is. So the branch could not fire, and that is the correct outcome: every
        platform this agent builds for has a channel, a named pipe or a Unix socket, and a
        channel that should have opened and did not is a failure worth an Error rather
        than a shrug. The branch is gone and the comment no longer offers a case that
        cannot happen.
      - `policycache.ErrNoBundle` contradicted a design decision eight lines above it:
        *"No usable bundle is not an error. The agent runs with no policy and reports
        version 0, which is what makes a first-boot agent ask for one."*
        `rollout.ErrNotReady` was superseded by `Assessment.Soaked`, which is the better
        answer -- the console can say "waiting" and show how much longer, where an error
        collapses that into "failing".
      - Each site now carries a sentence saying the sentinel is **deliberately** absent
        and why, because the next person to look will otherwise see the gap and fill it.
      - **The guard that makes this unrepeatable**, and it earned its keep immediately:
        grep found three, the test found four. `policycache.ErrNoBundle` was invisible to
        grep because `bundle.ErrNoBundle` in another package is alive and well. It is the
        third structural test in the repository.
      - The rule is "appears somewhere that turns it into a value" -- a return, an
        assignment, a composite-literal field, an argument to `fmt.Errorf` or
        `errors.Join`. **An appearance inside `errors.Is` deliberately does not count**,
        because that is precisely the use a never-returned error supports while meaning
        nothing: a branch that cannot fire looks exactly like one whose condition is rare.
      - Thirteen mutations. Five planted a defect the test must catch and it caught all
        five. Three more went the other way and are the ones worth recording: with the
        `errors.Is` prune neutered, with keys by bare identifier instead of by package,
        and with test files counted, a planted orphan **slipped through** -- which is what
        proves those rules are load-bearing rather than decoration. The keying one is the
        sharpest: the module declares `ErrClosed`, `ErrFull`, `ErrRejected`,
        `ErrBadSignature` and `ErrMalformed` in more than one package each, so a bare-name
        key lets a live sentinel vouch for a dead one somewhere else.
      - The remaining five mutations disabled one rule each to find out which the module
        actually exercises, and **three of them changed nothing**: assignments,
        composite-literal fields, and the check that a var is built from `errors.New` at
        all. The test comment names them as unexercised rather than leaving them looking
        verified. They are there so a package written tomorrow is not falsely accused,
        which is what gets a test like this deleted rather than fixed. The two that did
        matter: returns carry 42 of the 68 sentinels on their own, and `fmt.Errorf`
        outside a return carries exactly one, `licensing.ErrRefused`.
- [x] **The fleet was backing up and /metrics had nothing to say about it** --
      `maintenance/fleet.go`, `store/delivery.go`, `metrics/http.go`. Closes the debt
      recorded against the rejection-metrics entry in M1, which said in as many words
      that no series existed for spool depth or SIEM lag.
      - The control plane has counted what the endpoints **discarded** since the spool
        work. It published nothing about what they are still **holding**, and those are
        different questions with different windows. Dropped is data that is gone; by the
        time that counter moves the only thing left to do is explain it. Queued is data
        that still exists on a disk, and it rises first. The one you can act on was the
        one with no series.
      - Per device the console has shown it since the spool work. Deployment-wide -- where
        the operator of a multi-tenant service actually watches from -- there was nothing
        to alert on, so a site that lost egress this morning stayed invisible until its
        endpoints began overwriting their own telemetry.
      - Five gauges, no labels at all: `dssone_endpoint_spool_events` and `_max`,
        `dssone_fleet_devices`, `dssone_siem_backlog_seconds`, `dssone_siem_destinations`.
      - **Two of them exist only to stop the other three from lying**, which is the part
        worth recording. A zero backlog means "every feed is current" or "nothing is
        configured to forward anywhere", and those are opposite situations;
        `dssone_siem_destinations` is the only thing that separates them. `dssone_fleet_devices`
        does the same for the spool: zero queued across zero endpoints reads exactly like
        zero queued across a healthy fleet. It is published here rather than taken from
        `dssone_license_seats_used` because the multi-tenant service runs **unlicensed by
        design** -- so the deployment where these numbers matter most is precisely the one
        where that gauge is absent.
      - `_max` alongside the sum because a sum cannot separate one laptop that spent a
        fortnight offline from a site that lost egress, and those want different people.
      - **A quarantined endpoint is excluded, and DeliveryState deliberately still counts
        it.** The difference is the design decision in this unit. DeliveryState counts
        events already discarded -- a loss that happened, which stays true however long
        ago the machine went quiet. This counts events still sitting on a disk, which only
        means something for a machine somebody can still reach. A device silent for sixty
        days would otherwise pin the queue depth at its last reading forever, and a gauge
        that cannot return to zero is one an operator stops reading.
      - **On a failed query no gauge is written -- not a zero.** Publishing zero because
        the database did not answer would report an idle, healthy fleet at the exact
        moment the control plane stopped being able to see one. A monitoring system that
        says "fine" when it is broken is worse than none. The two queries record
        separately as `fleet_spool` and `fleet_siem`, so one failing does not blank the
        other's series, and `dssone_worker_errors_total` is what carries the failure.
      - Published once before the first tick, because a restart would otherwise leave
        every series absent for a minute and an absent series reads as healthy to most
        alerting rules -- the mistake this package's metrics have been bitten by before.
      - Eleven mutations. **One survived: the clamp on a cursor ahead of `now()`.** It is
        reachable rather than theoretical -- the forwarder advances the cursor to the
        timestamp of the last event it sent, and that timestamp comes off an endpoint
        whose clock we do not control, so one laptop an hour fast is enough. Unclamped it
        publishes a negative number of seconds, which every threshold rule reads as
        healthy. Covered now.
      - One mutation also went in the wrong place and passed for the wrong reason: two
        queries in `delivery.go` share the text `where enabled`, and the first edit hit
        the per-tenant one. Re-run against the right line, it failed as it should.
      - **Ran it and looked at the scrape**, which is where the numbers were confirmed
        rather than assumed: 824 events queued across 8 endpoints with a deepest of 412,
        matching the database directly, and `dssone_siem_destinations 0` alongside
        `dssone_siem_backlog_seconds 0` -- the case the destination count exists for, showing
        up on the first run.
      - The README's metric table and alerting examples are updated, including the note
        that the thresholds there are examples rather than defaults: where the line sits
        depends on the fleet, and fixing one in the product would be a statement about how
        much of a bank's record it is acceptable to lose.
- [x] **You could filter to a USB vendor and not find out which vendors existed** --
      `store/removable.go`, `api/removable.go`, `console/src/pages/Events.tsx`. The
      discovery half of removable-media control, built ahead of the enforcement half
      it feeds.
      - Since 0025 the event list has been filterable by vendor, which answers "show me
        everything that went to devices from this vendor". That is a question you can only
        ask **once you know the vendor is there**. Nothing answered the one that comes
        first, and it is the one an operator actually has before they have anything else:
        what removable media is in my fleet? Finding out meant scrolling an event list
        reading four-digit ids off individual rows until you believed you had seen them
        all -- which is the position every DLP deployment starts from, and the reason
        "discover, then control" is the order the work happens in.
      - `GET /api/v1/events/removable` rolls up every vendor with its events, endpoints
        and distinct models. **Endpoints is the column that earns its place**: the event
        count cannot separate one person's work stick from something plugged into every
        desk in a branch, and those are different decisions.
      - **The anonymous bucket is reported as a peer of the vendor list**, and it is the
        row most worth looking at. A summary showing the known vendors and silently
        omitting four hundred events from devices that identify as nothing describes a
        tidier estate than the one that exists -- and the cheap controllers that report no
        identity are exactly the ones nobody bought through procurement. Scoped to
        `destination_kind = 'removable'` specifically: a browser upload has no vendor
        either, and counting it turns a number about USB sticks into a number about
        everything.
      - The window defaults to **all of it**. A vendor last seen four months ago is still
        a vendor this tenant has, and a default window would make the list describe recent
        activity while claiming to describe an estate.
      - **Not built, and deliberately: vendor names.** Mapping 0781 to a manufacturer
        needs a sourced table -- the USB-IF list, whose licensing has to be settled before
        it goes into a commercial product -- and I am not going to guess them from memory.
        A plausible, wrong manufacturer in the evidence for an incident is worse than a
        hex id. The rollup ships with ids only and the gap is stated in DATA_MODEL.md.
      - Nine mutations. **One survived, and the test was mine to fix**: the ordering test
        used a fixture where the busiest vendor, 0781, was also alphabetically first, so
        count-ordering and id-ordering agreed and deleting the ORDER BY changed nothing.
        Re-seeded with the busy vendor sorting last.
      - **One property is asserted and cannot be proved**, which is worth recording rather
        than dressing up: removing the `, destination_vid` tie-break does not fail the
        stable-order test, because making Postgres emit the other order is exactly what is
        unspecified. The clause stays -- a list that reshuffles between loads is a real if
        small defect -- and the test comment says plainly that it pins the intended order
        without proving what enforces it.
      - **Two defects found by running it and looking**, neither of which any test caught.
        The JSON emitted `"vid": ""` and `"products": 0` on the anonymous row, inviting a
        client to treat blanks as data; it has its own shape now. And the collapsed panel
        read "3 vendors" for two vendors and one anonymous bucket -- the exact conflation
        the row exists to prevent, in the summary line for it. The label is now
        `estateSummary()` in format.ts with a test, because the obvious simplification
        (one total) is the bug.
      - Also from looking: the summary table inherited `width: 100%` from a page the event
        table below had already made wider than the viewport, so five short numbers were
        spread across a viewport and a half and no value sat near its own heading.
- [x] **Switching a policy off could silently rewrite it** -- `api/policies.go`,
      `console/src/pages/PolicyEditor.tsx`, `Policies.tsx`. Found by sweeping store
      methods nothing calls, which turned out to be the wrong description of the
      problem: `SetPolicyEnabled` was not dead code, it was the missing half of a
      feature.
      - The only way to disable a policy was `PUT`, which publishes a new immutable
        version of the document every time **by design** -- an incident cites the exact
        version that produced it, so that part is correct. What was not correct is what
        an administrator had to go through to reach it.
      - **The console's editor can represent four things and the model has nine.** It
        covers `channel` and the detector, count and label parts of `data`;
        `buildDocument` rebuilds the whole rule from the form and nothing else. So a
        policy carrying a `destination`, `subject`, `device` or `application` clause, an
        `any`/`not`, or an exact-match `dataset`, opened in the form and saved, was
        published as a different rule with no message anywhere.
      - **And the direction is the alarming one.** I wrote "narrower" in five places
        before running it and reading my own error message on screen. The clauses sit
        under an `all`, so dropping one removes a *restriction*: "Block Aadhaar to
        removable media" becomes "block Aadhaar over USB" and starts stopping work that
        was always allowed. That is the editor's own placeholder policy name, so the form
        shipped advertising an example it could not hold.
      - Two fixes. `POST /api/v1/policies/{id}/enabled` touches the flag and nothing
        else, so the urgent operation -- work has stopped across a branch, turn it off --
        cannot change what the rule matches. And the console round-trips a policy through
        the form before offering to edit it, refusing when the result would differ.
      - **Round-trip rather than a list of unsupported clauses.** A list has to be
        remembered every time the policy model grows, and forgetting is exactly how this
        happened. A round-trip asks the real question -- would saving change the rule? --
        and keeps asking it for free. Clause *reordering* counts as a difference: `all`
        is order-insensitive to the evaluator but the form emits a fixed order, so it
        refuses to edit a rule it would reorder rather than reordering it.
      - `enabled` is a `*bool`, so a request omitting it is refused rather than read as
        `false`. The defaulting bug there would switch a control off because somebody
        sent an empty object, and there is a test that sends one.
      - Audited as `policy.disable` / `policy.enable` rather than `policy.update` with a
        field, because "who turned enforcement off" is asked of the audit log directly and
        an action name is what it can be filtered on. Admin-only: an analyst who could
        disable a policy could turn the product off and leave the console looking normal.
      - Nine mutations, all caught -- five on the Go handler and store (defaulting the
        missing flag, dropping the admin check, auditing as `policy.update`, ignoring the
        requested value, swallowing a missing row) and four on the round-trip check
        (always true, always false, unsorted keys, and the undefined filter).
      - **One of those found dead code in my own new function.** The `undefined` filter in
        the canonicaliser survived its mutation because `JSON.stringify` already drops
        undefined object values. Removed rather than left as an unexercised branch with a
        comment claiming it did something.
      - Noticed in passing and **not** fixed: nothing in the store lists audit entries.
        They are appended and chain-verified, and the test here reads the table directly
        because there is no method to call. Worth its own unit.
- [x] **The audit log was write-only** -- `store/audit.go`, `api/audit.go`,
      `console/src/pages/Audit.tsx`. The largest "written and never read" in the
      codebase, and the one I recorded as worth its own unit while building the last
      one.
      - `audit_log` has been written since the first migration, from twenty-seven
        distinct actions: who viewed match evidence and who was refused it, who retired a
        device, who turned a policy off, who changed how long a tenant's data is kept.
        `VerifyAuditChain` confirmed the chain was intact. **Nothing could show anybody
        what the rows said.**
      - So the product could prove its audit trail had not been tampered with and could
        not show it to the person asking. Under the RBI's cyber-security direction and
        the DPDP Act that trail is the thing an auditor asks to see, and "our DBA can run
        a query" is not an answer: the people who need it are exactly the people without
        database credentials, which is why the table exists.
      - `GET /api/v1/audit` with filters on action, actor, target and window; a page
        under Governance. Paged newest-first on `seq` rather than `occurred_at`, because
        `seq` is unique per tenant and a timestamp is not -- two entries in the same
        millisecond would make a timestamp cursor skip one or repeat it. **No new index**:
        `unique (tenant_id, seq)` from 0001 already provides it, scanned backwards. That
        is the opposite of the mistake recorded twice above.
      - `GET /api/v1/audit/actions` feeds the filter from the data rather than a list in
        the source. An action missing from a hardcoded list is one an auditor cannot
        search for and will conclude never happened.
      - Open to the auditor role, closed to analysts. The log records who viewed match
        evidence, and reading what colleagues looked at is a governance function rather
        than part of triage. The shared `requireAuditor` helper replaced the check
        `handleVerifyAudit` had inline.
      - **The chain state is stated on the page, including when it is fine.** My first
        version stayed silent unless verification failed -- which recreates the
        absent-versus-healthy confusion this codebase keeps fixing: an auditor cannot tell
        a silent page from one where the check never ran, and "verified, 1,284 entries" is
        a sentence they came here to be able to repeat. A chain of zero entries says that
        instead of claiming a verified chain of nothing. It calls the same endpoint the
        Compliance Center's probe uses, not a second implementation -- and it makes
        `api.verifyAudit` reachable, which the console-reachability unit had recorded as
        deliberately unused.
      - **Two defects that only became visible once the log could be read**, which is the
        argument for building readers:
        `enrollment_token.create` had **no actor**. The token row has carried `created_by`
        since 0003; the audit entry carried neither id nor email, so the log recorded that
        a token was minted and not by whom -- and that token is the credential which lets
        a new machine join the fleet. Spotted because the new page rendered it as
        "system". The enrolment actions that genuinely have no actor keep none.
        And **"no detail" had two representations**: a nil map marshals to `null`, not
        `{}`, and fourteen call sites pass nil, so a client had to handle a field that was
        sometimes an object and sometimes not. Existing rows keep their bytes and still
        verify; the chain covers each row's own detail rather than a schema.
      - Seven mutations, all caught -- oldest-first, an ignored paging cursor, dropping
        the role check, locking the auditor out, bypassing RLS, reverting the null-detail
        fix, and reverting the token actor.
      - **One of those exposed a weak test of mine.** Mutating `InTenant` to `InSystem`
        did not fail the tenancy test, because every test in the package shares one
        database and tenant A's entries were simply off the end of an unfiltered first
        page. It filters to the exact target now.
      - Checked the layout at 1440px rather than guessing from the narrow preview pane:
        zero horizontal overflow. The scrolling I saw was the pane.
- [ ] Run the agent on real Windows and fix what that finds

**Exit criterion:** deployed on 100+ endpoints at a design-partner customer for four weeks,
under 2% CPU, and a measured false-positive rate on the labelled corpus. The corpus and the
measurement exist (M0); what is left is the deployment.

## M2 — Enforcement

Now, and only now, the kernel work. Blocking one channel well beats blocking six badly.

- [~] Windows minifilter driver for file I/O — builds in CI with the WDK (code analysis,
      `/WX`, a stamped INF that passes `infverif`) since 2026-12-09; not signed or loaded,
      because unsigned drivers do not load. Blocked on the EV certificate and Microsoft
      attestation signing ([ENFORCEMENT_SHIMS.md](ENFORCEMENT_SHIMS.md))
- [~] **Linux user-mode enforcement (fanotify)** -- `internal/agent/verdict/fanotify_*.go`,
      [ENFORCEMENT_LINUX.md](ENFORCEMENT_LINUX.md). Stage 5, **UNVERIFIED** (never compiled
      or run). Gates opens of existing files on removable and network mounts; write-to-USB
      is not covered. Lab plan in [validation/LINUX_ENFORCEMENT_LAB.md](validation/LINUX_ENFORCEMENT_LAB.md),
      **not executed**
- [ ] **Real-hardware validation** -- plan and never-executed smoke scripts in
      [validation/README.md](validation/README.md); nothing has run on a real machine
- [x] **User-mode verdict channel with hard timeout and fail-open** —
      `internal/agent/verdict`. The service side of ADR-0004 §1: a fixed binary frame over a
      named pipe, a 2-second budget inside the shim's 5, and an allow on every path that is
      not a clean policy decision. Built before the driver so the driver has a contract to
      be written against — and because `verdict_timeouts` and `shim_healthy` gate staged
      rollout, and until this existed the gate compared a constant zero against its
      threshold and passed every time. Semantics tested end to end; the named pipe itself
      has never run.
- [~] **USB device identity** -- `internal/agent/collectors/usbid.go`, `usbid_windows.go`. Not
      the control itself, which needs the driver above, but the thing the control is written
      against. `policy.DestinationSel` has carried `usb_vids`, `usb_pids` and `serials`
      since the policy model was written and the evaluator has always compared on them --
      and `collector.Destination` had no vendor or product field at all, so the decision
      loop built a destination with both empty. An administrator could write "block copies
      to any device that is not from our approved vendor", save it, watch it compile, sign
      and distribute to the fleet, and it would never once fire. Nothing said so, on the
      channel this list calls the highest-demand by a wide margin.
      - The fields are plumbed and tested: a `usb_vids` policy now fires through the
        decision loop, and a device from another vendor is not caught by it.
      - **Vendor and product are not the serial, and the difference is the point.** VID and
        PID identify a model -- "only IronKey devices" -- and survive a reformat. A serial
        identifies one device. Both are things a bank asks for and they are not
        substitutes.
      - The collector previously used the *volume* serial and its comment claimed that was
        "what let an admin write a policy about one specific approved USB stick". It is
        weaker than that: a volume serial is assigned at format time, so an allow-list
        built on it is one right-click from being defeated. The hardware serial from the
        USB descriptor is preferred now, with the volume serial as the fallback, and the
        comment says which is which.
      - A device that reports no serial descriptor gets a Windows instance id derived from
        the **port**. Treating that as a serial would allow-list a socket: any stick in that
        port admitted, the approved stick refused everywhere else. It is discarded.
      - **Not verified beyond compiling.** The parse is pure and exhaustively tested; the
        device-stack walk that feeds it is hand-declared cfgmgr32 bindings, because the
        pinned x/sys does not wrap `CM_Get_Parent`. It is the least-verified code in the
        repository and says so at the top of the file. Failure is bounded to losing a
        vendor id.
      - **Two gaps named rather than papered over.** The kernel shim path builds its
        destination from the driver's request, which carries no vendor or product, so
        enforcement through the shim will not see them until the collector's identity is
        shared with the verdict server -- moot today, since the driver is blocked on the EV
        certificate. And ingest collapses the whole destination into one `destination_detail`
        text column, so the server stores no vendor or product and the console cannot show
        which device. *The second of those is now closed; see the entry below.*
- [x] **Where the data went reaches the analyst** — `0025_destination_identity.sql`,
      `server/store/events.go`, `server/store/siem.go`, `server/siem/cef.go`,
      `console/src/lib/format.ts`. Three breaks in one chain, each of which looked like
      working code from either end of it.
      - The endpoint **matched on a device identity it then declined to report.**
        `protocol.Destination` has carried `vid` and `pid` since the wire format was
        written; the decision loop built its outgoing event without them. So the work in
        the entry above decided verdicts correctly and told the server nothing.
      - Ingest had **nowhere to put them.** Now two columns, constrained to four lowercase
        hex digits in the database as well as normalised at ingest -- `protocol.NormaliseUSBID`
        is shared by both ends, because two implementations of one rule drift and the drift
        looks like working code on both sides. A malformed id is dropped and the event is
        still stored: a bad vendor id is not a reason to lose the fact that a restricted
        file was copied.
      - `destination_kind` and `destination_detail` have existed since **0005** and were
        read back by exactly one query -- the policy simulator's replay. The console's
        event list did not select them and the SIEM feed did not carry them. An analyst
        could see that a file holding four hundred Aadhaar numbers was copied and not
        whether it went to a stick, a personal mailbox, or another folder on the same disk.
        That is the first question anybody asks about a copy, and the console could not
        answer it.
      - The SIEM feed now carries `dsDestination`, `dsDestinationDetail`, `dsUsbVendor`,
        `dsUsbProduct`, and `dhost` for the two kinds whose detail is a hostname. Keyed off
        the kind rather than sniffing the string: a serial can look like a hostname, and
        guessing would feed a USB serial to every correlation rule that reads `dhost` as a
        network peer.
      - **A device with no serial still reports a vendor**, and the console says
        "removable · unidentified" rather than a bare "removable" when there is nothing at
        all. The controllers that omit the optional serial descriptor are exactly the ones
        nobody bought through procurement, so "we could not identify it" is itself a
        finding an analyst should see stated.
      - Proved end to end rather than per layer: the formatter's own tests passed while the
        query feeding it selected no destination columns, so there is a test that ingests a
        real event and asserts the rendered line a sink receives. Eight mutations, all
        caught.
      - **Not done.** The event list cannot yet be *filtered* by destination -- the columns
        and the index are there, `EventFilter` is not. Nothing counts distinct devices per
        vendor. And the two USB columns are the only structured part of a destination: for
        every other kind the detail is still one text field whose meaning depends on the
        kind beside it. *The filter is now built; see the entry below.*
- [x] **Filtering the event list by where the data went** — `store.EventFilter`,
      `api/incidents.go`, `console/src/pages/Events.tsx`. 0025 created
      `events_destination_vendor_idx` for one question and nothing asked it for two work
      units; this closes a gap of my own making.
      - Three filters, because an investigation walks down them in order: the kind
        ("what left on removable media at all"), the vendor ("what went to devices from a
        vendor we never approved"), and the exact device.
      - The vendor is **normalised through `protocol.NormaliseUSBID`**, the same function
        the wire format and ingest use, so an administrator pasting the uppercase id
        Windows shows them finds the rows ingest stored in lowercase. A malformed one is
        a 400 rather than an empty list, on the same argument the channel filter already
        made: a typo that returns nothing reads as "this vendor had no activity".
      - **The device filter is a click on a row, not a text box.** Nobody knows vendor ids
        from memory; they see `0781:5583` on a row that looks wrong and want the rest of
        it. Which then produced its own defect, found by using it: the filter had no
        control, so the page said "2 filters active" with nothing on screen naming the
        second. There is now a removable label for it.
      - **The index is asserted, not assumed.** A test seeds 600 events, runs EXPLAIN and
        requires the vendor comparison to be an *index condition* rather than a filter.
        The first version only checked the index was named in the plan, and a mutation
        wrapping the column in `lower()` survived it -- the index is partial, so Postgres
        still picks it as "the rows that have a vendor" and filters on top. That is the
        most likely well-meant regression here and it is now caught.
      - Five mutations. Two survived and both were my tests: the one above, and an exact
        device match that no seeded serial was a prefix of, so exact and substring were
        indistinguishable.
      - **Not done.** Still nothing that counts distinct devices per vendor -- the
        filter answers "show me this vendor", not "which vendors are in my fleet".
- [x] **The selectors that never matched, and the one that always did** —
      `internal/policy/eval.go`, `server/api/policies.go`, `server/store/replay.go`,
      `agent/decision/loop.go`. Six condition dimensions the evaluator has compared on
      since it was written, and the decision loop filled the input behind none of them.
      Found by the same audit that produced the USB entries above, run once more.
      - **`application.signed: false` matched every operation on the endpoint.**
        `policy.Input.Signed` was a plain `bool` that nothing ever set, so every
        observation arrived asserting "this process is unsigned" -- and that is exactly
        how an administrator writes *block unsigned applications*. The rule matched
        Excel, Outlook and Explorer. In enforce mode it is not a missed detection, it is
        an outage, and it is the first rule a security team reaches for. `signed: true`
        was merely dead. It is a tri-state now: a signature nobody checked satisfies
        neither branch, so an unverifiable claim stops a rule rather than widening it.
        The cache fingerprint gets three distinct keys, or a decision made under
        "unknown" would be served as the answer for "unsigned".
      - **`device.os` is now fed** from `runtime.GOOS`. "Apply this rule only on Windows"
        is the ordinary way to scope a rule in a mixed fleet and it matched no endpoint
        anywhere. The simulator learns it from the enrolled device's row, so a replay and
        the fleet agree.
      - **`subject.groups`, `subject.departments`, `device.tags` and
        `application.publishers` are refused at publish time.** Each needs something that
        is not built -- a directory integration, tag delivery, Authenticode -- and until
        it is, a rule naming one compiles, signs, ships and cannot fire. The same stance
        the validator already took on `capture_evidence: full`, and its own doc comment
        already made the argument: silently storing a rule that can never fire is worse
        than refusing it. Each message names what is missing and what to write instead.
        The refusal recurses through `all`/`any`/`not`, which is how every non-trivial
        rule is written.
      - **Signature verification was not built rather than half-built.** The device-stack
        walk in the USB entry above is unexecuted Windows syscalls and that is an
        acceptable bet for a vendor id; Authenticode is the same bet for a *blocking*
        verdict on every operation, where being wrong is silent and constant. Refused
        instead, and said so.
      - **The simulator was being lied to as well.** `replay.go` put the one
        `destination_detail` column into *both* `Domain` and `Serial`, so a simulation of
        a rule allow-listing one approved stick matched browser uploads to a host of the
        same name. It now reads the kind, through one shared `policy.KindCarriesHost` --
        the SIEM feed needed the same answer and was about to hold a second copy of it.
      - `docs/POLICY_MODEL.md` overstated the model in three more places: its headline
        example used `optical` and `mtp`, which are not channels, and a `subject.groups`
        exception, which is now refused; the dimension table offered a fingerprint id and
        a browser tab origin that are not fields of `policy.Condition`. Corrected, with
        the working set written out.
      - Eight mutations, all caught. **Not done:** posture, corporate-network state,
        subject risk tier and the whole `context` row are not in the condition model at
        all -- not refused, absent, which is the honest state for something nothing has
        been built toward.
- [x] **The control plane could not tell you the fleet had gone quiet** —
      `internal/server/metrics`, `server/ingest`, `server/enrollment`.
      `dssone_events_total` and `dssone_enrollments_total` were declared in the metrics package
      from the day it was written and incremented by nothing. Not in the README's table,
      not in a test, not in a scrape.
      - The M1 exit criterion is a hundred endpoints running for four weeks at a design
        partner. The way anybody knows that is going well is the ingest rate, and the only
        evidence the control plane had was `dssone_http_requests_total` -- which stays
        perfectly healthy while every event in every batch is being discarded.
      - **A rejected event is a permanently lost event.** The acknowledgement tells the
        agent to drop it from its spool and nothing ever sends it again. So
        `dssone_events_rejected_total{reason}` is the series that catches a fleet and a
        control plane that have stopped agreeing about the protocol -- a mismatch that
        destroys data quietly and continuously and, until now, produced no signal at all.
      - **The reason label is a closed set of codes, never the rejection message.** Two of
        those messages quote what the agent sent; `/metrics` has no authentication, so a
        free-text label would let one misbehaving endpoint mint a time series per event.
        The registry's existing guard does not catch that: it refuses tenant-ish names and
        id-shaped values, which is a disclosure defence, not a cardinality one. A typed
        `ingest.Rejection` carries both forms so the two cannot be confused.
      - **The registry is a required constructor argument, not an optional setter.** A
        `WithMetrics` that `main.go` could forget to call reproduces the original bug
        exactly, and reproduces it silently. Nil panics at construction.
      - Enrollment counts three outcomes, not two. "The fleet is being turned away" and
        "our database is not answering" are the same silence from outside and want
        different people woken up.
      - **The guard that makes this unrepeatable:** a test parses this package's metric
        name constants and fails if any is referenced by nothing. Verified against a
        planted dead metric. It is the second structural test in the repository, after the
        renewal ordering one, and justified the same way -- the property is about the
        shape of the code.
      - Five mutations. One survived: the in-batch duplicate counter, because the test
        only exercised the across-batch path. Both are covered now.
      - **Not done.** No series for spool depth or SIEM lag; the agent reports the first
        in its heartbeat and the console shows it per device, but nothing aggregates it
        deployment-wide. *Partly closed by the entry below -- and the claim that the
        console showed spool depth per device was wrong: it was stored and displayed
        nowhere. Closed in full by `dssone_endpoint_spool_events` and
        `dssone_siem_backlog_seconds`; see the fleet-gauge entry at the end of M0.*
- [x] **The endpoint counted what it threw away and told nobody** — `agent/spool`,
      `0026_events_dropped.sql`, `agentapi/handlers.go`, `console/src/pages/Devices.tsx`.
      - The agent's spool has a byte cap. Past it, `makeRoom` discards the
        lowest-priority, oldest entries -- never a block or a quarantine, freely the
        telemetry that makes up a bank's "who copied what" history. It has counted every
        discard since it was written.
      - `Spool.TakeOverflowCount` existed to report that count, and its own comment said:
        *"Reported once when connectivity returns, so the server learns that this device
        lost telemetry rather than silently having a gap. A gap nobody knows about is the
        worst outcome."* **It had no caller outside the spool's own tests.** The comment
        described the outcome it called the worst one and asserted it had been avoided.
      - **Peek and commit, not take-and-clear.** A spool overflows because the uplink is
        down, which is exactly when the heartbeat carrying the number fails to send.
        Reading and clearing in one call loses the count in the one situation it exists
        to report. It is now committed only on an acknowledged beat, and *subtracted*
        rather than zeroed, so events discarded while the report was in flight survive.
      - The column **accumulates** rather than being assigned: the agent sends a delta
        because its own counter resets on restart, so storing the latest figure would make
        a device that lost a hundred events and then restarted read as having lost none.
        Negative deltas are clamped -- an endpoint is a program on somebody's laptop and
        must not be able to subtract its way back to a clean sheet.
      - `dssone_endpoint_events_dropped_total` is the fleet-wide series. Distinct from
        `dssone_events_rejected_total` on purpose: one is the control plane refusing what
        arrived, the other is data that never left the endpoint. A fleet that cannot reach
        us is exactly a fleet whose console nobody is watching.
      - The Devices page gains a **Delivery** column. Three states, and the distinction
        between the last two is the point: a spool holding events is a laptop on a plane;
        a spool that has overflowed is history that is gone. Loss is shown as critical and
        shown permanently -- fixing the cause stops the total growing, it does not erase it.
      - `agentapi.New` now refuses a nil registry, like `ingest.New` and `enrollment.New`.
        `Registry.Counter` tolerates a nil receiver, so a nil there silently discarded
        every series that listener produces -- including this one.
      - Six mutations. Two survived, both my tests: one deleted the heartbeat's report of
        the count while leaving the commit in place, the other blanked the spool columns
        in `ListDevices`, which no test read back.
      - **A cost, measured rather than shrugged at.** The Devices table is now twelve
        columns and overflows its container by 98px at a 1600px window, so an
        administrator scrolls to reach the Service actions. The Delivery column is 125px
        of that and shortening its text does not help -- the badge sets the floor. Kept,
        because hiding data loss to avoid a scrollbar is the wrong trade, but the table
        is over budget and the next column added to it should not be added.
      - **Not done.** Still no deployment-wide series for spool *depth* or SIEM lag.
        *The compliance half is the entry below.*
- [x] **The Compliance Center said the endpoints were reporting; it had only checked they
      were awake** — `compliance/probes.go`, `compliance/catalogue.go`,
      `store/delivery.go`.
      - `fleet_reporting` asked **"Are the endpoints actually reporting?"** and answered
        it from `last_seen_at` and nothing else. A device whose spool has overflowed
        heartbeats every thirty seconds while discarding the events it recorded, so it
        counted as reporting -- and that satisfied ISO 27001 A.8.16 (monitoring), A.8.15
        (logging), the RBI audit-log control and the DPDP logging rule, for a fleet that
        was losing its own record.
      - The same shape as the enforcement overclaim two milestones ago: a probe that knows
        one thing being read as evidence of another. The fix is the same -- narrow the
        original question to what it measures ("Are the endpoints checking in?") and make
        the other claim checkable. There is a test asserting the narrowed wording, because
        the failure mode is a sentence drifting back.
      - **`fleet_delivery`** is the new probe: how many endpoints have discarded events,
        and how many events are gone. **No tolerance band**, unlike every other fleet
        probe -- those have one because a fleet of any size has a machine being rebuilt,
        and a threshold here would be a statement about how much of a bank's record it is
        acceptable to destroy. Queued is reported without failing the control: those
        events still exist and drain when the uplink returns.
      - **`siem_forwarding` knew one failure mode** -- a destination with `last_error`
        set. Those are the loud ones and the console already shows them. The quiet one is
        a feed delivering successfully every pass and more slowly than events arrive,
        falling further behind for weeks with nothing erroring anywhere. It now measures
        the cursor age against `SIEMBacklogLimit`. Deliberately not derived from
        `siem.Lag`: that constant is the forwarder's correctness margin, and coupling a
        health threshold to it would make one number mean two things.
      - `store.DevicesLosingEvents` uses `devices_dropping_events_idx` from 0026 -- which,
        like the destination-vendor index before it, spent a work unit with nothing asking
        it anything. That is twice now; an index added without its query in the same unit
        is a pattern worth not repeating.
      - Six mutations. One survived: my retired-device test retired the *only* device, so
        the count was zero for the wrong reason and a mutation dropping the retired filter
        from the name query went unnoticed. A retired laptop would have sat at the top of
        the list an operator is told to go and fix.
      - Fixed in passing: `audit_chain_intact` reported "1 audit entries verified" on a
        page a compliance officer signs.
- [~] USB / removable media *control* (the highest-demand channel by a wide margin) —
      enforced on Linux (fanotify); recorded on Windows until the minifilter is signed; not
      seen on macOS ([SUPPORT_MATRIX.md](SUPPORT_MATRIX.md))
- [x] Clipboard and print control — the clipboard on all three systems through the session
      helper; print held until decided by the Windows spooler and CUPS (December 2026)
- [x] Policy engine end to end: authoring, compile, sign, distribute, cached evaluation
- [x] **Policy simulation** against replayed events — built in M1 rather than alongside the
      first blocking release, so the evaluator never had to be reworked to be replayable
- [x] **Verdicts applied on the endpoint: warn, justify, block, quarantine** --
      `internal/policy` (`Verdict.Blocks`, `.NeedsUser`), `internal/agent/browser`,
      `web/extension`. The policy model advertised eight verdicts and the endpoint
      implemented two. Warn and justify were indistinguishable from log: the operation
      proceeded and the user was told nothing. Quarantine did not even block -- the
      shim tested `v == Block`, so a quarantine policy permitted the file, moved
      nothing, and the console reported it as enforced.
      - **Warn** now delivers the message its author wrote. `Action.Message` and
        `Action.NotifyUser` were authored in the console, validated, compiled into the
        signed bundle, shipped to the endpoint, read by the evaluator -- and dropped at
        `decision.Result`, which had nowhere to put them.
      - **Justify** refuses, asks for a business reason, and records one event either
        way: the reason they gave, or that they were asked and declined. This is the
        control that makes DLP survivable in a bank -- an outright block earns a
        helpdesk ticket and eventually a request to switch the product off.
        `protocol.VerdictSummary.Justification` had existed since the wire format was
        written and nothing had ever set it.
      - `Enforced` now means the operation was actually stopped. Warn never stops
        anything and justify stops only on a decline, so reporting either as enforced
        told a reviewer the opposite of what happened.
      - **Not done: the Windows dialog and file quarantine movement.** The browser is
        the only channel with somewhere to ask today; the file and USB channels need
        the shim, and moving a quarantined file needs the driver. `Verdict.Blocks` is
        fixed, so quarantine stops the operation everywhere -- it just does not yet
        relocate the file.
- [x] **Incident management: triage workflow, evidence with RBAC gating** — assignment,
      status transitions, and an append-only note record (`incident_notes`, insert and
      select only, so an investigation note cannot be rewritten after the fact). Evidence
      is captured at the endpoint as masked values only, served by one endpoint gated on
      `users.may_view_evidence`, and audited on every read including the refusals. That
      grant was previously carried from the database through sessions and OIDC into the
      console's session object and enforced nowhere — a control that appears everywhere
      and gates nothing is worse than none, because reading the code suggests otherwise.
- [x] **Staged rollout + kill switch** (see ADR-0004) — built before the kernel work rather
      than alongside it, because both are the machinery that makes a bad enforcement release
      survivable, and machinery added after the thing it protects has never once been ready
      in time. Policy bundles stage through five rings on health-gated promotion; the kill
      switch is per-tenant, audited, and honoured by the decision loop. The two pieces that
      need the shim — honouring the switch when the user-mode service is unhealthy, and
      signing the directive — are listed under the driver work above. See ADR-0004's
      implementation-status table.

**Exit criterion:** blocking enabled in production at a design partner for four weeks with
under 1 false positive per endpoint per week.

## M3 — Coverage

- [~] macOS agent (entitlement permitting), monitor then enforce — the agent runs on macOS;
      user-mode channels enforce, file and device channels wait on the signed ES extension
- [x] **Data discovery on endpoints**, data inventory, data map — `internal/agent/discovery`.
      The collectors see data in motion; this is the other half of "where is our data",
      and it is the half that finds the forty gigabytes of customer exports nobody knew
      about. Rate-limited, pauses while the machine is in use, and checkpointed so a
      laptop closed every evening still finishes a pass. **SMB share scanning is not
      built** -- it needs credentials and a network mount, which is its own piece of work.
- [x] **Exact data matching** (hashed customer datasets) — `internal/edm`, uploaded through
      the console and distributed inside the signed bundle. Answers "is this one of ours"
      rather than "does this look like an identifier", which is the only thing that fixes
      the two residual false-positive sources in DETECTION.md §3 at the root -- and it
      catches the fields no pattern describes: customer names, internal account numbers,
      policy references. The uploaded CSV is streamed into a Bloom filter and discarded;
      nothing holds the dataset, on the server or the endpoint.
- [x] **Browser upload control** (extension-based; see ADR-0005 for why not TLS
      interception) -- `internal/agent/browser`, `cmd/dssone-browser-host`, `web/extension`.
      After USB this is the channel data actually leaves by, and it was the last
      uncovered one that needs no kernel driver and no Apple entitlement. Files chosen
      in a picker and text pasted into a page are held, inspected by the same decision
      loop every other channel uses, and either released or refused with a notice.
      Paste is the case nothing else could ever see: a customer list pasted into a
      webmail compose window never touches the disk.
      - Three processes, because the middle one has to exist: the browser spawns the
        native-messaging host as the logged-in user, and the decision has to happen in
        the agent because policy bundles, exact-match indexes, and the spool key live
        in the service directory an ordinary user must not be able to read.
      - The agent endpoint is reachable by that user by necessity, so the protocol is
        built to be worth nothing to hold: strictly additive, with no message that
        suppresses an event, lowers a verdict, or reads anything back. The caller
        cannot assert a user, and its browser name is allowlisted rather than passed
        through -- it reaches `ApplicationSel`, where a free-text value would satisfy
        an exception scoped to a trusted application.
      - **`content.js` is executed against a real DOM** (`make extension-test`), so the
        interception logic is a gate rather than a review. **Chrome itself is still not
        exercised**: the manifest, the service worker's lifecycle, native messaging, and
        whether Chrome accepts the `input.files` assignment are unverified. See
        `web/extension/README.md` for the exact boundary.
- [x] Email client and cloud-sync client control — webmail and the Outlook add-in enforce;
      cloud-sync folders are scanned before the client uploads (monitor)
- [x] **SIEM integration** (syslog/CEF, webhook) — `internal/server/siem`. Every bank SOC
      already has a console; a DLP tool that does not feed it is a second console nobody
      opens. ArcSight CEF over RFC 5424 syslog (TCP or TLS, octet-counted framing) and an
      HMAC-signed JSON webhook, filtered by risk score, delivered by a leased cursor so
      that two control-plane replicas cannot double-send. Wazuh accepts the syslog form
      without a custom decoder. **Match evidence is never forwarded** — it is gated on a
      per-user grant and audited on every read, and a syslog collector would route around
      both.
      - This is the product's first *outbound* integration, so it is the first place a
        tenant-supplied URL becomes a request our servers make. The guard is in the
        dialer's `Control` hook rather than before the dial, which is the only point a
        DNS-rebinding race cannot get past it. The address policy follows the deployment:
        private addresses are refused on the multi-tenant service and allowed in the
        customer-hosted edition, where the collector legitimately lives on a private
        network. See `internal/server/siem/guard.go`.
      - Delivery is **at-least-once**, not exactly-once, and the boundary is stated rather
        than hidden: events are read no closer than 30 seconds behind `now()`, because
        `received_at` is the ingest transaction's start time and a late commit would
        otherwise land behind a cursor that had already passed it.
- [x] **Risk scoring beyond the event-count model** -- `internal/server/risk`,
      `internal/server/ingest/hours.go`. The scorer was not so much thin as unfed: three
      of its inputs could never reach it, and the explanation it built was thrown away on
      every event the product had ever ingested.
      - **Exact-match results now leave the endpoint.** The agent has always worked out
        whether a file contains the tenant's own customer records and used it to pick a
        verdict; `protocol.Event` carried no field for it, so the strongest statement the
        product can make about a file died on the laptop. It now reaches the console, the
        score, and the SIEM feed (`dsExactRecords`). Counts only.
      - **`PrivilegedUser` and `OffHours` were declared, documented, weighted, and set by
        nothing.** Off-hours is now computed against a tenant working week -- configurable,
        defaulting to 09:00-19:00 IST Monday to Friday. Weights that cannot fire are worse
        than absent ones, because reading the model suggests they are being considered.
      - **The derivation is persisted** (`events.risk_factors`). The package opens by
        saying an analyst has to be able to look at a score of 90 and say why; until now
        the console could only show the 90.
      - Calibration held the line it was written to hold, and caught the first draft of
        this change doing the opposite: an exact match already promotes the label to
        RESTRICTED on the endpoint, so scoring it again at full weight put one customer
        record on a USB stick into CRITICAL -- which on a bank endpoint is the entire
        queue. What exact matching contributes that a label cannot is *how many*.
      - **UEBA baselines are still M6.** They need a year of history to be credible and
        nothing here pretends otherwise.

## M4 — Compliance Center

Cheap relative to its commercial value, and the clearest differentiator in the Indian
market. Could be pulled forward if a deal demands it.

- [x] **Control framework model + mappings** -- `internal/server/compliance`. DPDP Act and
      Rules, the RBI cyber-security framework, CERT-In directions, and the DLP-relevant
      subsets of ISO 27001 and PCI DSS. 24 controls.
      - The catalogue is Go, not rows, and the reason is the mappings: a mapping names a
        probe, and a probe is a function. As data those names drift out of step with the
        code silently, leaving a control evidenced by nothing -- which on this page is the
        exact failure the feature exists to prevent. As Go it fails the build.
      - SOC 2 and GDPR are **not** in the catalogue yet. Claiming coverage of a framework
        we have not mapped would be the same lie as a green checkbox, one level up.
- [x] **Automated evidence collection tied to real policies, incidents, and audit records**
      -- 17 probes, each a named query against live tenant data: the audit hash chain
      re-verified on demand, whether any enabled policy actually *stops* something rather
      than logging it, channel coverage, fleet reporting, incident backlog age, exact-match
      datasets, SIEM delivery health, the size of the evidence grant, whether the tenant CA
      key is genuinely ciphertext.
      - Nothing is remembered; it is recomputed. If the audit chain breaks on Tuesday, the
        controls resting on it are amber on Tuesday.
      - **The honesty rule.** A DLP product cannot attest to most of a security framework --
        physical security, board oversight, staff training. Those are `manual` and `manual`
        is never counted as satisfied anywhere. "We can evidence 11 of 24, here is which 11
        and here is the query behind each" is something a compliance officer can use;
        "24/24 green" gets them fired.
      - A probe that errors is `unknown`, deliberately distinct from a gap: "we checked and
        it is broken" and "we could not check" are different sentences.
- [x] **Control status dashboard, gap reporting, scheduled CSV export** --
      `internal/server/compliance`, `web/console/src/pages/Compliance.tsx`.
      - **Point-in-time snapshots.** The live page can only answer "how are we doing now";
        a regulator asks "how were you doing on 12 March", and that cannot be recomputed --
        by April the events have rolled off and the devices have been rebuilt. One stored
        evaluation per day, append-only by grant (`insert` and `select`, no `update`, no
        `delete`) for the same reason `incident_notes` is: "we were compliant in March" is
        exactly the sentence somebody would want to correct later.
      - The daily worker is safe on every replica with no lease. A unique constraint on
        (tenant, date) refuses the second write, so the only failure mode -- running twice
        -- is settled by the database. Same reasoning as event dedupe.
      - Asking for a date with no record returns 404 rather than the nearest earlier one.
        Handing an auditor the 4th when they asked for the 12th, with the difference in a
        footer, is how a report becomes wrong.
      - **PDF is not built.** CSV is what a GRC tool ingests and it is dependency-free;
        a PDF is what gets emailed, and it needs a rendering dependency in the control
        plane that has not been weighed against ADR-0009. Listing CSV as if it were both
        would be the kind of half-claim this whole milestone refuses.
- [x] **Retention enforcement: per-tenant, per-class deletion** --
      `internal/server/retention`, `0017_retention.sql`, the Retention card on the
      Compliance page. docs/DATA_MODEL.md §5 described a scheduled job from the first draft
      and there was none: the only thing enforcing retention was a compliance probe
      measuring how far past the ceiling we had drifted. A DLP product holds a record of
      every sensitive thing every employee touched, and held forever that is a better
      target than most of what it was bought to protect.
      - Events, match evidence, incidents, and expired sessions. Evidence has its own
        shorter window and is nulled in place rather than deleted with its row: the record
        that a match happened is what the reports are built from, and only the sensitive
        bytes need to go early. `DeleteExpiredSessions` already existed, described itself
        as "the retention sweep", and had no caller -- sessions accumulated for the life of
        the deployment.
      - **Floors in the database, defaults in Go.** A default is a product decision the
        console shows; a floor has to hold when the application is wrong. Two homes for one
        number is how the two stop agreeing, and a test asserts each floor against its
        check constraint.
      - Batched and capped, so one tenant that has just shortened its window from two years
        to thirty days cannot starve the fleet. No lease: `for update skip locked` means two
        replicas take disjoint batches, and deleting a row that is already gone is not an
        error. Same reasoning as event dedupe.
      - **The audit log is deliberately not swept.** No application role can delete a row
        from it, by grant, and a hash chain with a hole in it verifies for nothing after
        the cut. Its retention is enforced by never deleting -- the safe direction. The
        settings endpoint says so, and so does the console, because a page listing three
        windows reads as listing everything held.
      - The compliance probe stays a measurement rather than becoming "the sweep is
        configured". The sweep believes it deleted; the probe looks at what is on disk. A
        worker that never started, or a batch erroring every pass, shows up as data past
        its ceiling -- which no configuration check would ever catch.
      - Found and fixed a latent schema defect while doing it: every composite foreign key
        in the schema was declared `on delete set null` without a column list, so PostgreSQL
        nulled `tenant_id` too and the parent delete failed instead of orphaning the
        reference. `DELETE /api/v1/policies/{id}` returned a 500 for any policy an incident
        had ever cited. `0018_composite_set_null.sql`, with a test that fails on the next
        composite key added with the same spelling.

## M5 — Private edition

- [x] **Air-gap-capable install (compose)** -- `deploy/airgap/`, `deploy/Dockerfile`,
      `scripts/airgap-bundle.sh`, `go test ./deploy`. One tarball carried across on removable
      media: images, manifests, schema bootstrap and a checksum file covering every file
      inside.
      - Images pinned by digest with `pull_policy: never`. A tag is a name that has to be
        resolved and there is nowhere to resolve it; a missing image then fails at start,
        which an operator sees, rather than timing out against a registry, which looks like
        a hang.
      - **Secrets are files, not environment.** `docker inspect` prints a container's
        environment to everyone in the docker group -- in a bank, a team -- so the key that
        opens every tenant CA is mounted. Added `DLP_CA_KEK_FILE`, and the `_FILE` suffix
        works for any secret variable; setting both forms is refused.
      - Migrations are their own container, run to completion first. The schema is owned by
        `dlp_migrate`, a role the long-running server deliberately does not have, so folding
        them into startup would mean handing the server credentials it must not hold.
      - The image is `FROM scratch` over the binary `build-release.sh` already produced and
        `verify-reproducible.sh` already proved -- packaged, not rebuilt, so the published
        checksums still cover what runs. The cost is no shell to exec into, which is why the
        binary gained `-health-check`: the container healthcheck has nothing else to call.
      - **`go test ./deploy` is the gate.** There is no container runtime in CI and none at
        a customer, so the manifests are checked against the binary textually: every flag
        must be declared, every `DLP_*` variable must be read, every image must carry a
        digest, metrics must stay on loopback, and the server must never hold the schema
        role. A manifest setting `DLP_DB_URL` where the binary reads `DLP_DATABASE_URL`
        parses, starts, and silently ignores the operator -- that is what this catches.
      - **MinIO, OpenSearch and NATS are deliberately absent**, though this line asked for
        them. None is referenced by a line of Go: events are in PostgreSQL, there is no
        object store and no message bus. Bundling them would give a bank three more services
        to patch and get approved, for components that do not exist. A test fails the build
        if one reappears.
      - One of my own tests was vacuous and mutation testing caught it: the environment-
        variable check was anchored with `^` and no multiline flag, so it matched nothing and
        passed for every manifest. It now also fails if the pattern stops matching.
- [x] Helm chart (`deploy/helm/dssone`, December 2026), linted and rendered for every size
      in CI; not yet installed on a live cluster by the project. The appliance covers one VM,
      and signed offline content bundles cover air-gapped feeds ([deploy/helm.md](deploy/helm.md)).
- [x] **Offline licensing** -- `internal/license`, `internal/server/licensing`,
      `0022_deployment_identity.sql`, `dssonectl license`. The codebase already reasoned about
      a "licence seat" in five places -- the enrollment upsert, the store's token
      redemption, the agent's machine id derivation, the `devices` column comment in
      `0001_core.sql` -- and nothing anywhere counted one. The
      private edition is sold per installation to customers who frequently have no route
      to the internet, so entitlement has to travel as a signed file.
      - **A licence problem never stops the product protecting data.** Not ingest, not
        policy evaluation, not the agents in the field, not the console. What it refuses
        is *growth*: enrolling a machine that is not already a device here. A DLP
        deployment that stops watching because an invoice is late has turned a billing
        dispute into a security incident.
      - The seat cap has a deliberate hole. A machine id already enrolled is admitted
        even over the cap and even long past expiry, because that is a laptop being
        rebuilt and turning it away disarms an endpoint the customer already paid for.
        Renewal is never licensed at all. Retiring a device is how a seat comes back,
        which is most of why the console has the button.
      - **The clock is the only oracle an air-gapped deployment has, so it is
        ratcheted.** The highest wall clock ever observed is recorded, and expiry is
        judged against the later of it and now -- winding the clock back stops time
        rather than reviving a licence. Generous tolerance and surfaced rather than
        silent: a day's slack, then a banner, because it is as likely to be a
        misconfigured host as anybody being clever.
      - Bound to a deployment identity generated on first start, so one agreement
        cannot quietly cover two production installations. Binding is per agreement,
        not a default: it costs a re-issue if the customer ever rebuilds.
      - **It is a commercial control, not a security boundary, and the code says so.**
        The customer holds the binary and can replace the public key; nothing here
        resists that, because obfuscated code in the control plane of a data-protection
        product is a worse trade than the revenue it protects.
      - **No feature tiers.** A `features` field written into every licence and gating
        nothing is the exact defect this milestone list has now recorded three times. It
        arrives with the price list it describes, under a new token prefix -- the format
        is versioned by prefix precisely so an old binary refuses a restriction it
        cannot enforce instead of ignoring it.
      - Found while running it: the seat warning used an absolute floor of five seats,
        so a two-seat pilot displayed "2 licence seats left" with nothing enrolled, for
        ever. Also fixed a shutdown ordering bug it exposed -- the database pool closed
        before the context was cancelled, so every background worker logged "closed
        pool" on a clean exit.
- [x] **Offline detector and content updates** -- `internal/detection/content`,
      `detection.Extend`, `dssonectl content`, `dssone-server -content`. An air-gapped bank
      installs a version and keeps it for a year, while the things it is meant to detect
      keep moving: a payments provider launches and its UPI handles are simply not
      recognised, a remittance advice starts saying "beneficiary" where the term list says
      "account". Every one of those is a data change, and the only way to deliver one was a
      binary upgrade -- a change-management process measured in months. Detection quietly
      degraded and nothing could tell.
      - **What may be data is a considered line, not a convenience.** Context terms, lookup
        tables, confidence knobs, and structural pattern detectors. Never a validator:
        Verhoeff, Luhn and the GSTIN check digit are algorithms, and an algorithm delivered
        as data is a plugin system, which is a much larger decision than this one. A
        detector needing a new checksum still needs a release, and the tooling says so.
      - A pattern from a pack cannot claim checksum-grade confidence, because there is no
        validator behind it -- otherwise a content update could silently promote guesses
        into blocked transfers on a fleet in enforce mode. It also cannot omit a redaction
        strategy: this product retains evidence, and "keep the match" is the one default
        that is never acceptable here.
      - **A data-defined regex is safe here because Go's regexp is RE2.** No backtracking,
        linear in the input, so the usual objection -- one document hanging an endpoint --
        does not apply. That is load-bearing and recorded in a test: on a PCRE-style engine
        this mechanism would need a complexity budget and a timeout rather than a length cap.
      - **The agent verifies the vendor's signature itself**, out of the bundle, against a
        key compiled into the agent. The bundle is already signed with a key the agent
        pinned at enrollment, so this is a third check -- and it is the one that matters,
        because a content pack is an instruction about what to look for and a forged one is
        an instruction to stop looking. A control plane that has been taken over can
        withhold a content update but cannot forge one.
      - A pack that does not verify leaves the endpoint on its built-in detectors, loudly.
        The built-in set is complete; packs add to it. Refusing to evaluate would turn a
        badly copied file into an unprotected laptop.
      - `dssonectl accuracy -content pack.dscon` measures a pack against the labelled corpus
        before it ships. A pack that raises recall on one identifier and costs four points
        of precision on another is invisible without that, and is a hundred false positives
        a day in a bank.
      - Signed with the same key as the licence under a different context. Honestly
        recorded: separate keys would be better key management, and the domain separation
        is what keeps one document from being replayed as the other.
      - Per-device confirmation followed in its own pass: the heartbeat carries what each
        endpoint is actually running, `GET /api/v1/content` compares that against what is
        being distributed, and the Devices page has a Detection column. The **rejection** is
        the reason it was worth doing separately -- see the entry below.
      - Two of my own tests were vacuous and mutation testing caught both: one claimed to
        prove the licence/content domain separation but failed on payload validation
        instead, and one claimed to prove the built-in-redefinition guard that the
        registry's own duplicate check already provides.
- [x] **Fleet detection-content visibility** -- `0023_content_health.sql`,
      `store.ContentStatus`, `GET /api/v1/content`, the Devices page's Detection column,
      the `detection_content_current` probe. Closing the gap the entry above declared: the
      control plane knew which pack it was *sending* and had no idea which pack any endpoint
      was *using*.
      - Two columns rather than one nullable version, and that is the substance of it.
        "Running the built-in set because no pack was sent" and "running the built-in set
        because the pack would not verify" are the same number and completely different
        events, and collapsing them is how the second hides inside the first.
      - **The rejection is a security signal, not a lag.** An endpoint refusing a pack is a
        corrupt file on one machine and a tampered distribution path across several. It
        outranks a fleet that is merely behind, everywhere it is reported: the console
        names the hosts in red, and the compliance probe reports it ahead of "no pack
        configured" -- because a device reporting that it refused a pack we are not sending
        is the most interesting sentence on that page.
      - A device that has never reported is not counted as running anything. Inventing an
        answer is how a console ends up asserting coverage that does not exist.
      - **Found by writing the end-to-end test:** content was resolved lazily, on the first
        file inspected, so a laptop that had received a pack and touched nothing reported
        the built-in set. The heartbeat now resolves it. A quiet machine was lying about its
        detection state, and the console would have acted on it.
      - Mutation testing found the agent's rejection flag -- the entire security signal --
        had no assertion on it anywhere, and that the heartbeat wiring was uncovered. Both
        now have tests, the second end to end through the wire and the store.
- [x] **Documented, tested upgrade path** -- `internal/server/store/upgrade_test.go`,
      docs/DATA_MODEL.md §6. Migrations had only ever been applied all at once to an empty
      database, which is the one situation in which a migration cannot fail: no rows means
      no `NOT NULL` column without a default, no check constraint violated by existing data,
      no foreign key revalidated against anything. The first customer upgrade would have
      been the first real run.
      - The fixture seeds at an early migration and only touches tables from 0001 and 0005,
        whose shape is fixed for ever, so every migration added from now on is tested
        against a populated database with nobody having to bump a baseline at release time.
      - It also compares an upgraded schema against a freshly built one object by object --
        columns, constraints, indexes, grants, RLS flags -- because a migration whose effect
        depends on whether rows were present produces two schemas that behave the same until
        the day they do not.
      - **It found a live defect on its first run.** The backfill at the end of
        `0009_triage.sql` had never done anything in any deployment: migrations run as
        `dlp_migrate`, which is under `FORCE ROW LEVEL SECURITY` with no tenant bound, so
        every `UPDATE` matched zero rows and the migration was recorded as applied.
        Corrected by `0021_triage_backfill_redo.sql`, and
        `TestADataMigrationEscapesRowLevelSecurity` fails the next migration that modifies
        tenant-scoped rows without saying so.
      - Measured what an upgrade costs: `0018` revalidates a foreign key on `events` under
        `ACCESS EXCLUSIVE`, about 200 ms per 2 million rows. Previously an assumption in a
        comment.
- [x] **Restore verification** -- `internal/server/preflight`, `dssone-server -verify`. Generic
      PostgreSQL tooling can tell an operator the rows came back; it cannot tell them the
      rows are *openable*, which is the half that fails silently. Checks the schema is
      current, the deployment key matches, **every sealed value in the database actually
      decrypts**, and every tenant's audit chain still verifies. Counts and row labels only;
      never plaintext.
      - The sealed-value sweep is the check nothing else makes. The startup key check opens
        a canary written when the key was first recorded, so a deployment that has been
        through `-accept-kek-change` has a canary that opens beside a CA sealed last year
        that does not.
      - **It failed on the first real database it was pointed at.** The development
        deployment's bundle signing key had been sealed under a KEK lost before the key was
        pinned to a file; the canary verified, the control plane reported healthy, and
        `POST /api/v1/bundles/publish` had been returning `internal error` for days. Nothing
        else in the product reported it.
      - Surfaced continuously as well as on demand: `secrets_openable` in the Compliance
        Center answers the same question per tenant, on the page an auditor reads. It is
        also the honest answer to "do you test your backups" -- restoration testing is an
        explicit control in ISO 27001 A.8.13 and the RBI framework.
- [x] **High availability, and the backup procedure** --
      `internal/server/store/concurrency_test.go`, README "Running more than one" and
      "What to back up". Fourteen places in this codebase carried a comment saying a worker
      or a write was safe on every replica. Every one of those is a claim about what happens
      when two processes do the same thing at the same instant, and not one had ever been
      run that way: they were reviewed, which for concurrency is the same as untested,
      because the failure only appears under a race an ordinary test never creates.
      - Fifteen proofs, each starting its workers on a barrier so they collide on purpose
        and each asserting the invariant rather than the absence of an error. "Both calls
        returned no error" is not the property; "a three-use token was redeemed twenty
        times" is.
      - **The enrollment token cap is a security property and is now tested as one.** A
        use-capped token is what bounds the damage when one leaks into a ticket or a build
        log; if two agents redeeming at once could both pass a cap of one, the cap is
        decoration and a leaked token is worth the whole fleet.
      - Every mechanism has a mutation behind it -- removed, and the test confirmed to
        fail. Two were instructive. Removing the audit chain's advisory lock does **not**
        corrupt the chain, because the unique constraint on `(tenant_id, seq)` catches it;
        what happens instead is that 17 of 24 concurrent appends *fail*. The lock is what
        makes auditing work, and the constraint is what makes it correct, and neither
        comment said which.
      - The second: removing `for update skip locked` from the retention sweep left every
        row deleted exactly once and the test passing. Exactly-once comes from the DELETE,
        not the skip -- a blocked `for update` re-reads its row and finds it gone. What the
        skip buys is parallelism, so it got a test that holds rows locked deliberately and
        asserts the other sweeper does not wait. The comment in the test now says which
        mechanism provides which property.
      - **Backup is not the database.** The KEK or KMS access, the licence, the content
        pack and the agent listener's key all have to be kept too, and the KEK must not be
        kept beside the dump -- a `pg_dump` next to the key that opens it is one artefact,
        not two. `-verify` is the only thing that tells an operator the halves they kept
        still fit together.
      - **Now also proved this way:** the rollout promoter's row lock and the quarantine
        sweep, closing the gap this entry itself used to name. Firing `MaxRing + 1`
        concurrent advances at a rollout starting at ring 0 shows the row lock forcing
        total order on them -- every ring reached exactly once, the last twice, once for
        the advance that reaches `MaxRing` and once for the completion that finds it
        already there. The quarantine sweep carries no lock at all, deliberately: eight
        sweepers racing over the same stale fleet show its plain `UPDATE ... where
        quarantined_at is null` is enough on its own, because a sweeper blocked on a row
        another is updating re-reads that predicate once the first commits and finds it
        already false. Each mutation-tested the same way as the rest of the file:
        removing the lock, and separately the predicate, reliably fails the corresponding
        test before being reverted.
- [x] **Deployment key rotation** -- `internal/server/deploykey/rekey.go`,
      `dssone-server -rekey`. One key protects every secret at rest and the product had no way
      to change it. A bank's key policy says annual rotation; PCI DSS and the RBI framework
      both require a defined cryptoperiod. The only path on offer was
      `-accept-kek-change`, which rotates nothing -- it abandons everything sealed under the
      old key. "Re-mint every tenant CA, re-enrol every endpoint, re-upload every dataset"
      is an outage, not a procedure.
      - Open with the old, seal with the new, write back with the canary **in one
        transaction**. A rotation that cannot finish leaves the database entirely on the old
        key, because half-and-half is the state no single key recovers.
      - Nothing is regenerated: same CA key, same signing keys, same salts, different
        encryption. No agent re-enrols, no bundle is re-signed. Audited per tenant, because
        "was our CA key re-encrypted, and when" is a question a tenant's own auditor asks.
      - Refuses a rotation from a key the database is not on -- including on a deployment
        with nothing sealed yet, where there is no value to fail on and the rotation would
        otherwise "succeed" and silently move the deployment's key identity. That gap was
        found by mutation testing, not by the first draft of the tests.
      - Retired keys that no longer open do not block it: nothing loads them again.
- [x] **Customer-managed encryption keys** -- `internal/server/kms`, `pki.EnvelopeSealer`.
      "We hold our own keys" is a procurement gate, not a feature request: a bank buying a
      product that stores their customers' identifiers wants to be able to make that store
      unreadable without asking us, and wants their own audit log of every time it was
      unlocked.
      - **The Sealer interface was described as the KMS seam and could not have been one.**
        `Seal`/`Open` took no context, so any implementation making a network call would have
        been uncancellable, unable to inherit a request deadline, and undrainable at
        shutdown -- a key manager outage would have turned every enrollment into a goroutine
        waiting on a socket with nobody able to stop it. Threading a context through fifteen
        call sites was the first half of this work and the reason the seam is now real.
      - Envelope encryption, not direct: a fresh data key per value, and the key manager
        only ever sees 32 random bytes. The plaintext of a CA private key never leaves the
        process, so the customer's KMS audit log does not become a transcript of every
        secret we hold.
      - **Nothing is cached.** A cache of unwrapped data keys is a copy, in our memory, of
        exactly what the customer moved to a key manager to stop us holding -- and it would
        mean revoking our access in their KMS did nothing until a restart. Affordable
        because nothing here is hot: roughly 170 unwraps a day for a 5,000-endpoint fleet.
      - **The most consequential decision: an unreachable key manager is never a key
        mismatch.** With a local key the two cannot come apart, and the existing check
        conflated them for good reason. With a managed key a brief outage otherwise reads as
        a changed deployment key -- and the flag an operator reaches for when told that is
        `-accept-kek-change`, which replaces the canary and abandons the database. That
        flag is now refused when the key manager simply did not answer. Mutation testing
        printed the disaster verbatim: with the guard removed, an outage produces a message
        instructing the operator to run it.
      - HashiCorp Vault Transit only, over `net/http`, no SDK -- eight direct dependencies
        still. AWS KMS, Azure Key Vault and PKCS#11 are explicitly not built. (Superseded
        December 2026: AWS KMS, Azure Key Vault / Managed HSM and Google Cloud KMS are built;
        a PKCS#11-only HSM is reached through Vault. See [deploy/HSM.md](deploy/HSM.md).)
      - Moving on and off managed keys is the existing `-rekey`, in both directions, tested.
        The customer rotating their *own* key inside Vault costs us nothing: the stored
        ciphertext keeps its `vault:vN:` marker.
      - **Not yet run against a real Vault.** Tested against a stand-in implementing the
        documented Transit contract and driven end to end -- enrollment, publishing, an
        outage, a rotation each way. The README says so, and the note stays until it is
        false.
      - Two of my own tests were vacuous and mutation testing caught both: one claimed to
        prove the additional-data binding and passed with it removed (the per-record data
        key was doing the work, and the comment now says so), and one claimed to prove the
        response size bound while failing for an unrelated reason.

## M6 — Differentiation

- [x] **AI/LLM channel: inspect prompts before submission** -- `internal/agent/browser`,
      `web/extension`. Pulled forward from M6 because the browser extension built in M3
      is the delivery vehicle, so this was an increment rather than a subsystem -- and
      because `ai_prompt` already existed in the policy model, the ingest allowlist and
      the risk table at 16 points, produced by nothing. Declared, weighted, and fed by
      nothing is the same defect this project has now fixed three times.
      - **Typed prompts, not just pasted ones.** The paste handler already caught a
        customer list pasted into a chat box. What worries a bank is somebody describing
        an account in their own words, one sentence at a time, never touching the
        clipboard -- and a paste handler never sees any of it. Interception is at
        submission (Enter, or the send button), which is the last moment the text is
        still ours and the first moment it is complete.
      - Its own channel rather than a browser upload with a different operation. "Somebody
        uploaded a file to a website" and "somebody pasted the customer table into ChatGPT"
        are different questions for a policy author, different rows in a report, and --
        since the two channels carry different risk weights -- different scores.
      - The assistant list is served by the agent on the hello and configurable per
        deployment, so a bank rolling out its own internal LLM sees prompts to it on the
        next browser start rather than after a Chrome store review. The extension ships
        with a default copy so it works before it has ever spoken to the agent.
      - Warn and justify work here too. Blocking an assistant outright is what makes
        people use their phone instead; asking for a business reason keeps the work
        visible and leaves a record.
      - **The prompt interception is executed** (`make extension-test`, 13 tests): the
        cancellation, the cleared composer, the refused prompt that is deliberately not
        restored, Shift+Enter left alone, and the lookalike host that is not an
        assistant. Still not exercised in Chrome — see the M3 entry above.
- [x] **AI/LLM channel: mask sensitive content instead of only blocking it** --
      `internal/policy` (`Action.RedactContent`), `internal/agent/decision/redact.go`,
      `internal/agent/browser` (`ReasonRedacted`), `web/extension/content.js`. The unit
      above gave a policy author one lever on a prompt: let it through or stop it. A bank
      wants a third answer for the case that is actually common -- "summarise this
      customer: A Sharma, account 5010023..." is one sentence a person needed an
      assistant's help with and one account number it should never have seen. Blocking the
      whole sentence is what teaches people to paste the same question into a personal
      phone instead, which is strictly worse than what this replaces.
      - **Composes with the verdict rather than replacing it.** A policy pairs
        `redact_content: true` with whatever verdict it already carries -- typically
        `block` -- and the event still records that verdict. Redaction is a property of
        what leaves the endpoint, not a sixth thing next to allow/warn/justify/block; the
        events table, the kill switch, and every existing consumer of `Verdict` keep
        meaning exactly what they already mean.
      - **The mask is the detector's own**, the identical `detection.Match.Redacted`
        `capture_evidence: redacted` already uses, so what a person on the other end of a
        prompt sees is governed by the same UIDAI-guided masking as what an analyst sees
        in an incident. A match with no detector-produced mask -- keyword and exact-match
        detectors never carry one -- gets a generic `[redacted]` rather than being left in
        the clear: unlike evidence capture, skipping an unmasked match here means the raw
        value ships anyway, so content redaction cannot take evidence's trade.
      - **Only a synchronous channel can act on it, and said so rather than pretended
        otherwise.** Answering with different content than was sent needs a caller
        waiting on the answer, which is the browser channel's shape and not a file
        collector's -- a customer list already on a USB stick has nowhere to receive a
        rewritten copy back. Set on a `usb` or `print` policy, the field is evaluated and
        has no observable effect, the same position `message` and `notify_user` already
        occupy off a synchronous channel. Extended to both halves of the browser channel
        that carry free text -- a typed prompt and a pasted one -- not only the one this
        unit was named for.
      - **The kill switch outranks it.** Rewriting what a user sends is acting on a
        tenant's policy, and "suppressed" means this tenant's policies do not act today; a
        suppressed decision gets the unmodified content and an ordinary allow, same as
        every other verdict does while suppressed. Tested by asserting the negative
        (`TestASuppressedRedactDecisionIsNotRewritten`) rather than only the positive path,
        because the positive path alone would have passed with the check missing entirely.
      - **No new counter, no new heartbeat field, no console column.** A redacted decision
        is recorded as an ordinary event with whatever verdict its policy carries, visible
        in the existing event stream. Surfacing it as its own fleet-wide metric is real
        work -- a heartbeat field, a migration, a Devices column -- and doing that
        half-way to make this unit look bigger would be the exact defect the structural
        tests in this roadmap keep being written to catch.
      - Tested end to end: `internal/agent/decision/redact_test.go` (span replacement,
        overlap and stale-offset handling, out-of-order matches, the placeholder
        fallback), `TestRedactContentMasksAnAIPrompt` and
        `TestRedactContentIsInertWithoutInlineContent` in the decision loop, and
        `TestARedactedPromptIsAllowedWithMaskedContent` /
        `TestASuppressedRedactDecisionIsNotRewritten` in the browser server. The extension
        side is executed the same way the rest of this channel is: `make extension-test`
        drives a real DOM through both the paste and prompt paths and asserts the masked
        text, not the original, is what ends up sent.
      - **No guided-editor support**, deliberately consistent rather than an oversight:
        `capture_evidence` has none either, and both are reachable through the same
        JSON/API authoring path power users already use for every `Condition` field the
        guided form cannot represent. Adding a checkbox for one and not the other would be
        a smaller, newer version of the exact drift `policy.disable`'s own history in this
        roadmap exists to prevent.
- [~] **AI DLP beyond the browser.** (December 2026: an optional agent proxy judges direct
      calls to the OpenAI and Anthropic APIs; desktop AI apps go through the clipboard.) The
      browser channel covers a chat tab; it is one of
      at least five places a prompt or an agent's own tool call can move data today, and
      the other four are unbuilt:
      - Desktop AI clients (ChatGPT desktop, Claude desktop, Copilot inside Word/Excel/
        Outlook) never touch a browser DOM. Needs the same clipboard/file collectors this
        agent already has, taught to recognise an AI-client destination process.
      - IDE-embedded AI (Copilot, Cursor, agentic coding tools) sends proprietary source
        and secrets continuously through autocomplete, not through a deliberate paste --
        a distinct detection problem, code and config rather than PII.
      - Direct calls to an LLM provider's API bypass every browser- and desktop-level
        control. Needs an egress-proxy layer this agent does not have, with LLM API
        endpoints as a named destination category -- the same subsystem network DLP would
        need, not a second one.
      - An **agent acting on its own** -- reading files, calling tools, moving data with
        nobody typing anything in the moment -- is a DLP actor this model has no shape
        for: every policy here evaluates a human's operation. Prompt-injection-driven
        exfiltration through an agent's own legitimate tool access is the sharp version of
        this and content-matching alone does not catch it, because nothing "sensitive-
        looking" was typed by a person.
      - Data going *into* models -- fine-tuning sets, RAG vector stores, embeddings -- is
        DSPM pointed at a kind of store this product does not scan, tied to the DSPM gap
        below rather than a separate one.
      Destination risk-tiering (an enterprise, zero-retention AI tenant is a different
      policy tier than the consumer product) and shadow-AI discovery (what is actually in
      use before it can be governed) both want the egress-proxy work above before they can
      be more than the assistant-host list this channel already has.
- [x] **Fleet visibility: scheduled software inventory** --
      `internal/agent/software`, `internal/server/store/software.go`,
      `internal/server/agentapi/software.go`, the Software page. The first slice of the
      osquery/Fleet shape (docs/features/06-fleet-visibility.md), chosen deliberately ahead
      of live ad-hoc query: scheduled inventory is the capability Fleet's own usage shows
      is used day to day, and it needed nothing this agent did not already have --
      collectors already run one per OS behind a shared interface, and the wire discipline
      (device from the certificate, never the body; a report that replaces what it held) is
      the discovery scan's own pattern with the one thing a scan needs that this does not:
      a generation, because listing installed software is a single, fast, in-memory
      operation, not a filesystem walk that can run for hours.
      - **Every report is a complete snapshot**, deliberately unlike `/findings`. No
        generation, no `final` flag: the server replaces what it held for a device with
        exactly what one request says, upsert-and-delete-the-rest in one transaction. An
        empty report is not a special case skipped as "nothing to send" -- it retires
        everything, because a device with nothing installed is reporting the truth.
      - **Unique on (device, name, version), not (device, name).** A version upgrade is
        visibly a new row with its own `first_seen`, the same reasoning
        `discovery_findings` already applies to a rescan not losing when a file first
        appeared.
      - **The Windows lister reads the registry's own three Uninstall locations** --
        64-bit, WOW6432Node for 32-bit apps on a 64-bit machine, and per-user under HKCU --
        de-duplicated, `SystemComponent` entries filtered the way Windows itself excludes
        them from Add/Remove Programs. Compiled and vetted for `windows/amd64` and
        `windows/386` on every `make lint`; not executed on real hardware, the same
        verification status as every other Windows-native collector in this agent (see
        docs/AGENT.md#verification-status). Every other platform reports nothing, honestly,
        rather than erroring -- the same position the browser channel's missing-platform
        case was in before that sentinel was found to be dead code.
      - **`TestEveryTenantScopedTableForcesRLS` did exactly its job**: the new
        `device_software` table failed the isolation suite until it was added to the
        maintained table list, which is the test discovering the omission before a
        customer would have.
      - Console: a Software page under Fleet, a name search, and a reusable `ThemeToggle`
        (Zustand-backed, cycling system/light/dark) added to the sidebar -- the CSS
        variable theming this console already had (`styles.css`'s light/dark tokens,
        validated against contrast) had no control to switch it manually until now.
      - Tested end to end: span-free unit tests for the reporter's interval loop and error
        handling, a real-Postgres suite covering replacement, version upgrades, an empty
        report retiring everything, and device identity coming from the certificate, plus
        the theme store's state-transition logic.
- [x] **Fleet visibility: file-integrity monitoring** -- `internal/agent/collectors/fim.go`,
      `internal/agent/decision/loop.go`, `internal/policy` (`Channel.FIM`),
      `internal/server/risk/score.go`. The pillar's second slice, and a smaller unit than
      software inventory because its shape turned out to need almost none of that unit's
      new infrastructure: a FIM observation is event-shaped -- "this file changed at this
      moment" -- so it rides the existing collector interface, `protocol.Event`,
      `POST /events`, and the `events` table end to end, rather than a new protocol type,
      store table, and endpoint.
      - **A tripwire, not a content feed.** Watches a small, explicitly configured set of
        security-critical files (a system binary, a hosts file, a driver) rather than the
        broad tree FileCollector already reports every write on for content inspection.
        Portable, not platform-specific: hashing a file needs nothing an OS does not
        already give every Go program, and a one-hour poll is the right trade for paths
        that change rarely by design -- unlike FileCollector, which needs a live event
        stream because ordinary work happens continuously on the trees it watches.
      - **Reported once per actual change**, via a baseline persisted alongside the
        spool. The deletion case is the one that needed care: the last known-good hash is
        kept, marked deleted, rather than discarded, specifically so a file deleted and
        then replaced with different content is still caught on reappearance -- discarding
        it on deletion would have made that exact tampering pattern invisible, treated as
        a fresh, unquestioned first sight.
      - **`shouldSkip`'s existing cheap-filter path hard-codes Allow and never reaches
        `policy.Evaluate`.** Correct for an empty file or a delete op; wrong for FIM, where
        a tenant's `warn` + `create_incident` policy has to be reachable. Found by asking
        what the existing skip path actually does rather than assuming a new channel could
        reuse it, the same audit habit that found `browser.ErrUnsupported` and
        `policycache.ErrNoBundle` as dead sentinels earlier in this document -- here the
        mistake would have been the opposite one, a channel silently unable to ever
        produce a warning. `Evaluate` gives FIM its own branch: content is never read, but
        policy is still evaluated on the channel alone.
      - **Risk-scored on its own terms.** `channelPoints` scores "how hard is this to undo
        or observe," which presumes something moved; nothing moves here, so `fim` is
        weighted instead on what a tenant chose to tripwire being, by construction, named
        security-critical -- documented inline in `score.go` rather than left to look like
        an oversight next to a table about data movement.
      - **`block` and `quarantine` are recorded, not enforced**, and POLICY_MODEL.md says
        so plainly: there is no interception point in this channel's path, since the
        observation arrives after the change already happened. The channel is `warn` +
        `create_incident`'s, the same way `redact_content` is the browser channel's.
      - Tested end to end: eleven collector-level cases (first sight, unchanged, change,
        deletion, deleted-then-replaced, an identical restore, a path dropped from
        configuration, baseline persistence across a restart) and a decision-loop test
        proving a `fim` policy is actually reachable and that content is never inspected.
- [x] **Fleet visibility: live ad-hoc query** -- `internal/server/commands`,
      `internal/server/store/commands.go`, `internal/server/agentapi/commands.go`,
      `internal/server/api/commands.go`, `internal/agent/commands.go`. The pillar's third
      slice, and the first thing to use `GET /commands`, which docs/AGENT_PROTOCOL.md had
      documented since it was first written and nothing had implemented -- so this is
      generic operator-command dispatch, not a bespoke query-only mechanism, and scan-now,
      collect-diagnostics, update, and uninstall (named in that same table since before any
      of them existed) can reuse it.
      - **A third store shape**, deliberately distinct from the other two this pillar has
        used: not `discovery_findings`'s append-only generations, not
        `device_software`'s snapshot-replace, but a short-lived request/response row --
        `device_commands`, with `completed_at`/`result`/`error` filled in once by whichever
        device answers it. Added to `tenantScopedTables` in `isolation_test.go` on the
        migration's own commit, not discovered by the suite failing afterward -- the lesson
        from `device_software` making the same omission the last time this pillar added a
        table.
      - **Long-poll on both ends of one exchange**, not one: `internal/server/commands`
        gives the agent's long-poll a `PendingNotifier` and the console's dispatch-and-wait
        request a `ResultNotifier`, both the identical per-replica-plus-cross-replica-poll
        shape `internal/server/bundle`'s `Notifier` already uses for policy distribution --
        a wake in-process on the replica that made the write, picked up within one poll
        interval by every other replica holding a connection open. Built as a concrete
        `*store.DB`-backed service rather than behind an interface, matching how bundle's
        own `Service.Run` works and not the abstraction an earlier draft assumed existed.
      - **A fixed query surface, never arbitrary SQL.** `QueryPayload.Table` names one of a
        closed set the agent knows how to answer -- `device_info` today -- the same
        discipline osquery itself uses, for a sharper reason here: a device answering an
        operator's query is exactly the shape of capability a compromised or spoofed
        control plane would want to abuse. A table the agent does not recognise, or a
        command kind it does not implement, comes back as `CommandResult.Error`, never a
        dropped command and never both an answer and an error at once.
      - **The console's request genuinely waits**, up to 20 seconds, on the same
        `ResultNotifier` the agent's own answer wakes -- not a poll from the browser. A
        device that does not answer in time is reported `"pending"`, not an error: the
        command stays queued for whenever it next checks in, and the response carries the
        command id to check back with. Gated on `investigatorOr403`, open to every role but
        auditor -- the same boundary `triageOr403` already draws for incident work, because
        asking a device a bounded question is investigative, not a fleet-wide
        configuration change the way retiring or revoking one is.
      - **Device identity from the certificate, never the URL**, on the agent's result
        post -- the same rule `/findings` and `/software` follow, and for the reason
        `TestCommandResultDeviceComesFromTheCertificate` states directly: one device
        answering, or silently consuming, another device's command is the failure mode a
        forged id would produce if the row were addressed any other way.
      - **Console:** a **Query** button beside the existing device lifecycle actions,
        open to the same non-auditor roles as the endpoint -- not a new table column; the
        Devices table already carries twelve.
      - **Not built:** fanning a query out across a fleet and collecting partial answers
        within a deadline. Today's console dispatches to, and waits on, one device; a
        fleet-wide aggregation view is a larger piece of UI that does not change anything
        about the protocol underneath it, so it waits for a second query table worth
        asking a fleet about at once.
      - Tested end to end at every layer: the two notifiers' Wait/Notify semantics and the
        cross-replica poller against a real Postgres, the agent-facing long-poll and result
        handlers over real mTLS (queued-before-poll, wakes-on-arrival, tenant scoping, a
        forged device id answering another device's command), the console endpoint's role
        gate and its wait-then-read-back behaviour including the pending-timeout path, and
        a real agent answering `device_info` and reporting errors for an unknown table or
        an unsupported command kind.
- [x] Insider-risk analytics / UEBA — December 2026: repeat offenders, cross-channel chains,
      per-person baselines and behaviour indicators for human review only (Insider risk and
      Reports › Insights); no learned model
- [x] **Document fingerprinting** -- `internal/fingerprint`, built on `internal/edm`'s own
      Bloom filter. Recognises a specific document, or a verbatim excerpt of one, by its own
      content rather than a regulated identifier; wired into the real-time decision loop
      only, not yet the at-rest scanner or a policy condition. See
      [docs/features/01-detection-classification.md](features/01-detection-classification.md#document-fingerprinting)
      for the full status.
- [~] OCR, screenshot control, ML classification — OCR and screenshot handling are built
      (saved captures read and vaulted, clipboard images cleared, watermarks); no system
      prevents a capture; ML classification is not started
- [x] Linux endpoint agent — enforces through fanotify

## What is deliberately late, and why

| Item | Why it waits |
| --- | --- |
| Linux endpoints | Target market (banks, NBFCs) is a Windows fleet. Linux is servers, which is a different product. |
| ML classification | Regex + checksums + exact data matching get you to high precision far cheaper. ML is a slide, not a control. |
| Screenshot/screen-recording control | High cost, easily circumvented by a phone camera, mostly a checkbox in RFPs. |
| Network/inline DLP | Different product, different buyer, different sales motion. |
| MDM/UEM (device enrollment profiles, conditional access, lock/wipe, app deployment) | A different product with a different buyer, built on PKI this control plane already has. Integrate with a customer's Jamf/Intune, do not become one. |
| Fleet visibility: YARA malware scanning, fleet-wide query fan-out, vulnerability/patch management | Scheduled inventory, FIM, and single-device live query are shipped (docs/features/06-fleet-visibility.md); a rule engine, a query aggregation view across many devices, and patch management are not. |
| AI DLP beyond the browser tab (desktop AI clients, IDE-embedded AI, direct LLM API egress, agent tool-call policy, data into RAG/training) | Each needs its own new capability — desktop process awareness, an egress proxy, or a DLP actor model that is not "a human's operation" — not an extension of the browser channel shipped in M6. |
