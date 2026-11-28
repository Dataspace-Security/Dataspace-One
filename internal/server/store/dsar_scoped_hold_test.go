package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
)

// A scoped legal hold covers a person when ANY record a DSAR erasure would
// touch relates to a held person or device -- not only their events and
// incidents. When it does, the whole erasure is withheld and recorded: the
// held record keeps the name, and so does every other record of theirs.
//
// Each case gives the subject exactly one record that ties them to the hold,
// plus an ordinary event on a device the hold does not name. The second
// proves the whole request was withheld, not just the held row.

type scopedHoldFixture struct {
	tenant     store.Tenant
	held       store.Device // named on the hold
	free       store.Device // not named
	heldPerson string       // named on the hold
	heldUser   uuid.UUID    // heldPerson's account
	subject    string
	subjectID  uuid.UUID
	extraHeld  []string // more people the case puts on the hold
}

func (f *scopedHoldFixture) exec(t *testing.T, sql string, args ...any) {
	t.Helper()
	if _, err := adminConn(t).Exec(context.Background(), sql, args...); err != nil {
		t.Fatalf("seed: %v\n%s", err, sql)
	}
}

func (f *scopedHoldFixture) text(t *testing.T, sql string, args ...any) string {
	t.Helper()
	var s string
	if err := adminConn(t).QueryRow(context.Background(), sql, args...).Scan(&s); err != nil {
		t.Fatalf("read back: %v\n%s", err, sql)
	}
	return s
}

func TestAScopedHoldWithholdsErasureForEveryRecordKind(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		// seed makes the one record tying the subject to the hold and
		// returns a reader for the column erasure would have changed.
		seed func(t *testing.T, f *scopedHoldFixture) func() string
		want func(f *scopedHoldFixture) string
	}{
		{
			name: "event on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				holdEvent(t, f.tenant, f.held, "held-ev", f.subject, time.Hour, false)
				return func() string { return actorOf(t, f.tenant, "held-ev") }
			},
		},
		{
			name: "archived event from a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				holdEvent(t, f.tenant, f.held, "arch-ev", f.subject, time.Hour, false)
				f.exec(t, `with moved as (delete from events where tenant_id = $1 and event_id = 'arch-ev' returning *)
					insert into events_archive select * from moved`, f.tenant.ID)
				return func() string {
					return f.text(t, `select actor_user from events_archive where tenant_id = $1 and event_id = 'arch-ev'`, f.tenant.ID)
				}
			},
		},
		{
			name: "incident from a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				inc := holdEvent(t, f.tenant, f.free, "inc-ev", f.subject, time.Hour, true)
				f.exec(t, `update incidents set device_id = $2 where id = $1`, *inc, f.held.ID)
				return func() string { return f.text(t, `select user_ref from incidents where id = $1`, *inc) }
			},
		},
		{
			name: "incident handled by a held person",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				inc := holdEvent(t, f.tenant, f.free, "asg-ev", f.subject, time.Hour, true)
				f.exec(t, `update incidents set assigned_to = $2 where id = $1`, *inc, f.heldUser)
				return func() string { return f.text(t, `select user_ref from incidents where id = $1`, *inc) }
			},
		},
		{
			name: "note on a held device's incident",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				inc := holdEvent(t, f.tenant, f.held, "note-dev", "someone@bank.example", time.Hour, true)
				note, err := testDB.AddIncidentNote(ctx, f.tenant.ID, *inc, f.subjectID, f.subject, "looked at it")
				if err != nil {
					t.Fatal(err)
				}
				return func() string { return f.text(t, `select author_email from incident_notes where id = $1`, note.ID) }
			},
		},
		{
			name: "note on a held person's incident",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				inc := holdEvent(t, f.tenant, f.free, "note-person", f.heldPerson, time.Hour, true)
				note, err := testDB.AddIncidentNote(ctx, f.tenant.ID, *inc, f.subjectID, f.subject, "looked at it")
				if err != nil {
					t.Fatal(err)
				}
				return func() string { return f.text(t, `select author_email from incident_notes where id = $1`, note.ID) }
			},
		},
		{
			name: "exception request from a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				req, err := testDB.CreateApprovalRequest(ctx, f.tenant.ID, f.held.ID, "k-"+uuid.NewString(), "usb", f.subject, "please")
				if err != nil {
					t.Fatal(err)
				}
				return func() string { return f.text(t, `select actor_user from approval_requests where id = $1`, req.ID) }
			},
		},
		{
			name: "exception request decided by a held person",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				req, err := testDB.CreateApprovalRequest(ctx, f.tenant.ID, f.free.ID, "k-"+uuid.NewString(), "usb", f.subject, "please")
				if err != nil {
					t.Fatal(err)
				}
				f.exec(t, `update approval_requests set decided_by = $2 where id = $1`, req.ID, f.heldUser)
				return func() string { return f.text(t, `select actor_user from approval_requests where id = $1`, req.ID) }
			},
		},
		{
			name: "exception grant on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				id := store.NewID()
				f.exec(t, `insert into exception_grants (id, tenant_id, device_id, policy_id, source, code_seq, actor_user, duration, expires_at)
					values ($1, $2, $3, gen_random_uuid(), 'offline_code', 1, $4, '1d', now() + interval '1 day')`,
					id, f.tenant.ID, f.held.ID, f.subject)
				return func() string { return f.text(t, `select actor_user from exception_grants where id = $1`, id) }
			},
		},
		{
			name: "exception grant made by a held person",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				id := store.NewID()
				f.exec(t, `insert into exception_grants (id, tenant_id, device_id, policy_id, source, code_seq, actor_user, duration, expires_at, created_by)
					values ($1, $2, $3, gen_random_uuid(), 'offline_code', 1, $4, '1d', now() + interval '1 day', $5)`,
					id, f.tenant.ID, f.free.ID, f.subject, f.heldUser)
				return func() string { return f.text(t, `select actor_user from exception_grants where id = $1`, id) }
			},
		},
		{
			name: "employee report on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				holdEvent(t, f.tenant, f.held, "fp-ev", f.subject, time.Hour, false)
				if _, err := testDB.CreateFalsePositiveReport(ctx, f.tenant.ID, f.held.ID, "fp-ev", nil, "mine", time.Now()); err != nil {
					t.Fatal(err)
				}
				return func() string {
					return f.text(t, `select comment from false_positive_reports where tenant_id = $1 and event_id = 'fp-ev'`, f.tenant.ID)
				}
			},
			want: func(*scopedHoldFixture) string { return "mine" },
		},
		{
			name: "tamper report on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				r, err := testDB.InsertTamperReport(ctx, f.tenant.ID, store.TamperReport{
					DeviceID: f.held.ID, Kind: "config_tampered", Detail: "settings edited by " + f.subject, OccurredAt: time.Now(),
				})
				if err != nil {
					t.Fatal(err)
				}
				return func() string { return f.text(t, `select detail from device_tamper_reports where id = $1`, r.ID) }
			},
			want: func(f *scopedHoldFixture) string { return "settings edited by " + f.subject },
		},
		{
			name: "clean-up task on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				insertCleanupTask(t, f.tenant, f.held, f.subject)
				return func() string {
					return f.text(t, `select owner_ref from cleanup_tasks where tenant_id = $1 and device_id = $2`, f.tenant.ID, f.held.ID)
				}
			},
		},
		{
			name: "clean-up task raised by a held person",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				insertCleanupTask(t, f.tenant, f.free, f.subject)
				f.exec(t, `update cleanup_tasks set created_by = $2 where tenant_id = $1`, f.tenant.ID, f.heldUser)
				return func() string {
					return f.text(t, `select owner_ref from cleanup_tasks where tenant_id = $1 and device_id = $2`, f.tenant.ID, f.free.ID)
				}
			},
		},
		{
			name: "remote session on a held device",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				insertRemoteSession(t, f.tenant, f.held, f.subject)
				return func() string {
					return f.text(t, `select local_user from remote_sessions where tenant_id = $1 and device_id = $2`, f.tenant.ID, f.held.ID)
				}
			},
		},
		{
			name: "remote session by a held technician",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				insertRemoteSession(t, f.tenant, f.free, f.subject)
				f.exec(t, `update remote_sessions set technician_email = $2 where tenant_id = $1`, f.tenant.ID, f.heldPerson)
				return func() string {
					return f.text(t, `select local_user from remote_sessions where tenant_id = $1 and device_id = $2`, f.tenant.ID, f.free.ID)
				}
			},
		},
		{
			name: "adaptive escalation of a held person",
			seed: func(t *testing.T, f *scopedHoldFixture) func() string {
				f.extraHeld = append(f.extraHeld, f.subject)
				if _, _, err := testDB.OpenEscalation(ctx, f.tenant.ID,
					store.RepeatCandidate{PolicyID: uuid.New(), ActorUser: f.subject, Count: 3}, time.Now()); err != nil {
					t.Fatal(err)
				}
				return func() string {
					return f.text(t, `select actor_user from adaptive_escalations where tenant_id = $1`, f.tenant.ID)
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tenant := newTenant(t, "alpha")
			f := &scopedHoldFixture{
				tenant:     tenant,
				held:       enrollTestDevice(t, tenant, "HELD-"+uuid.NewString()),
				free:       enrollTestDevice(t, tenant, "FREE-"+uuid.NewString()),
				heldPerson: "held-" + uuid.NewString() + "@bank.example",
				subject:    "subject-" + uuid.NewString() + "@bank.example",
			}
			f.heldUser = newUser(t, tenant, f.heldPerson)
			f.subjectID = newUser(t, tenant, f.subject)
			owner := newUser(t, tenant, "owner-"+uuid.NewString()+"@bank.example")

			read := tc.seed(t, f)
			holdEvent(t, tenant, f.free, "baseline", f.subject, time.Hour, false)
			want := f.subject
			if tc.want != nil {
				want = tc.want(f)
			}
			if got := read(); got != want {
				t.Fatalf("seeded record reads %q, want %q", got, want)
			}

			if _, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "docket 9", store.LegalHoldScope{
				Scope: store.LegalHoldScoped, DeviceIDs: []uuid.UUID{f.held.ID},
				People: append([]string{f.heldPerson}, f.extraHeld...),
			}); err != nil {
				t.Fatal(err)
			}
			counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, f.subject, &owner)
			if err != nil {
				t.Fatal(err)
			}
			if counts.Withheld == nil || counts.Withheld.HoldScope != store.LegalHoldScoped {
				t.Fatalf("erasure was not withheld under the scoped hold: %+v", counts)
			}
			if got := read(); got != want {
				t.Errorf("held record changed under the hold: %q, want %q", got, want)
			}
			if got := actorOf(t, tenant, "baseline"); got != f.subject {
				t.Errorf("the rest of the erasure ran: unheld event now names %q", got)
			}
			var withheldRecorded bool
			if err := adminConn(t).QueryRow(ctx, `
				select withheld is not null from dsar_erasures
				where tenant_id = $1 and subject_hash = $2`,
				tenant.ID, store.SubjectHash(tenant.ID, f.subject)).Scan(&withheldRecorded); err != nil || !withheldRecorded {
				t.Errorf("the withheld erasure was not recorded (err %v)", err)
			}
		})
	}

	t.Run("a person the hold does not reach is erased", func(t *testing.T) {
		tenant := newTenant(t, "alpha")
		held := enrollTestDevice(t, tenant, "HELD-"+uuid.NewString())
		free := enrollTestDevice(t, tenant, "FREE-"+uuid.NewString())
		owner := newUser(t, tenant, "owner@bank.example")
		const who = "carol@bank.example"
		holdEvent(t, tenant, free, "carol-ev", who, time.Hour, false)
		req, err := testDB.CreateApprovalRequest(ctx, tenant.ID, free.ID, "k-"+uuid.NewString(), "usb", who, "please")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := testDB.SetScopedLegalHold(ctx, tenant.ID, owner, "docket 9", store.LegalHoldScope{
			Scope: store.LegalHoldScoped, DeviceIDs: []uuid.UUID{held.ID}, People: []string{"held@bank.example"},
		}); err != nil {
			t.Fatal(err)
		}
		counts, err := testDB.EraseSubjectDataBy(ctx, tenant.ID, who, &owner)
		if err != nil {
			t.Fatal(err)
		}
		if counts.Withheld != nil || counts.Events != 1 || counts.ApprovalRequests != 1 {
			t.Fatalf("erasure of a person the hold does not reach: %+v", counts)
		}
		var actor string
		if err := adminConn(t).QueryRow(ctx, `select actor_user from approval_requests where id = $1`, req.ID).Scan(&actor); err != nil {
			t.Fatal(err)
		}
		if actor != store.ErasedPlaceholder {
			t.Errorf("request names %q after erasure", actor)
		}
	})
}
