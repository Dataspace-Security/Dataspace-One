// Package auditexport periodically exports Postgres audit_log batches per
// tenant to append-only JSONL files and Ed25519-signed checkpoints stored in
// write-once (WORM / SIEM) storage, persisting state in audit_export_checkpoints
// (migration 0355).
package auditexport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/patch/manifest"
	"github.com/dataspace-security/dssone/internal/server/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Checkpoint is one signed entry in checkpoints.jsonl.
type Checkpoint struct {
	TenantID  string `json:"tenant_id"`
	Seq       int64  `json:"seq"`
	Hash      string `json:"hash"`
	FromSeq   int64  `json:"from_seq"` // (from_seq, seq]
	File      string `json:"file"`
	FileSHA   string `json:"file_sha256"`
	CreatedAt string `json:"created_at"`
	KeyID     string `json:"key_id"`
	Signature string `json:"signature"`
}

func (c Checkpoint) payload() []byte {
	c.Signature = ""
	b, _ := json.Marshal(c)
	return b
}

// ExportedEvent is one row inside audit-<from>-<to>.jsonl.
type ExportedEvent struct {
	Seq         int64           `json:"seq"`
	OccurredAt  string          `json:"occurred_at"`
	ActorEmail  string          `json:"actor_email"`
	ActorRole   string          `json:"actor_role,omitempty"`
	Action      string          `json:"action"`
	TargetType  string          `json:"target_type"`
	TargetID    string          `json:"target_id"`
	Result      string          `json:"result,omitempty"`
	Sensitive   bool            `json:"sensitive,omitempty"`
	IP          string          `json:"ip,omitempty"`
	Detail      json.RawMessage `json:"detail,omitempty"`
	HashVersion int16           `json:"hash_version"`
	PrevHash    string          `json:"prev_hash"`
	RowHash     string          `json:"row_hash"`
}

// Exporter appends unexported audit_log events for all active tenants.
type Exporter struct {
	DB  *store.DB
	Dir string
	Key ed25519.PrivateKey
	Log *slog.Logger
}

// LoadOrCreateKey loads or generates the Ed25519 checkpoint signing keypair.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	if k, err := manifest.LoadPrivate(path); err == nil {
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	pub, priv, err := manifest.GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, manifest.EncodePrivate(priv), 0o600); err != nil {
		return nil, err
	}
	pubPath := strings.TrimSuffix(path, ".key") + ".pub"
	return priv, os.WriteFile(pubPath, manifest.EncodePublic(pub), 0o644) // #nosec G306 -- a public key, meant to be read
}

// ExportAll runs one export pass across all live tenants.
func (x *Exporter) ExportAll(ctx context.Context) error {
	if x == nil || x.DB == nil || strings.TrimSpace(x.Dir) == "" {
		return nil
	}
	if x.Key == nil {
		key, err := LoadOrCreateKey(filepath.Join(x.Dir, "audit-checkpoint.key"))
		if err != nil {
			return err
		}
		x.Key = key
	}
	var tenants []uuid.UUID
	if err := x.DB.InSystem(ctx, func(ctx context.Context, tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `select id from tenants where deleted_at is null order by created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				return err
			}
			tenants = append(tenants, id)
		}
		return rows.Err()
	}); err != nil {
		return err
	}
	for _, tid := range tenants {
		if _, err := x.ExportTenant(ctx, tid); err != nil && x.Log != nil {
			x.Log.Error("audit WORM export failed", "tenant", tid, "err", err)
		}
	}
	return nil
}

// wormExportBatch is how many new audit rows one pass will write. The next
// pass continues at last_seq, so a long catch-up walks forward instead of
// re-reading the chain.
const wormExportBatch = 5000

// ExportTenant exports new audit events for tenantID since its last checkpoint.
func (x *Exporter) ExportTenant(ctx context.Context, tenantID uuid.UUID) (Checkpoint, error) {
	tDir := filepath.Join(x.Dir, tenantID.String())
	if err := os.MkdirAll(tDir, 0o750); err != nil {
		return Checkpoint{}, err
	}

	var fromSeq int64
	if err := x.DB.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `select last_seq from audit_export_checkpoints where tenant_id = $1`, tenantID).Scan(&fromSeq)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		return Checkpoint{}, err
	}

	if last := lastCheckpointSeq(tDir); last > fromSeq {
		return Checkpoint{}, fmt.Errorf("export directory %s has checkpoints up to seq %d ahead of database %d (restored backup?)", tDir, last, fromSeq)
	}

	var events []ExportedEvent
	var headSeq int64
	var headHash string
	// seq > fromSeq in the query. Filtering after a read of the oldest
	// 50,000 rows stops advancing once those rows are all already exported.
	if _, err := x.DB.ExportAuditSince(ctx, tenantID, fromSeq, wormExportBatch, func(e store.AuditEntry) error {
		if e.Seq <= fromSeq {
			return nil
		}
		rowHex := hex.EncodeToString(e.RowHash)
		prevHex := hex.EncodeToString(e.PrevHash)
		events = append(events, ExportedEvent{
			Seq:         e.Seq,
			OccurredAt:  e.OccurredAt.UTC().Format(time.RFC3339Nano),
			ActorEmail:  e.ActorEmail,
			ActorRole:   e.ActorRole,
			Action:      e.Action,
			TargetType:  e.TargetType,
			TargetID:    e.TargetID,
			Result:      e.Result,
			Sensitive:   e.Sensitive,
			IP:          e.IP,
			Detail:      e.Detail,
			HashVersion: e.HashVersion,
			PrevHash:    prevHex,
			RowHash:     rowHex,
		})
		if e.Seq > headSeq {
			headSeq = e.Seq
			headHash = rowHex
		}
		return nil
	}); err != nil {
		return Checkpoint{}, err
	}
	if len(events) == 0 {
		return Checkpoint{}, nil
	}

	name := fmt.Sprintf("audit-%012d-%012d.jsonl", fromSeq+1, headSeq)
	tmp := filepath.Join(tDir, name+".part")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o640) // #nosec G302 -- audit export files are group-readable for the archive operator, never secret
	if err != nil {
		return Checkpoint{}, err
	}
	bw := bufio.NewWriter(f)
	enc := json.NewEncoder(bw)
	for _, ev := range events {
		if err := enc.Encode(ev); err != nil {
			f.Close()
			return Checkpoint{}, err
		}
	}
	if err := bw.Flush(); err != nil {
		f.Close()
		return Checkpoint{}, err
	}
	_ = f.Sync()
	_ = f.Close()
	finalPath := filepath.Join(tDir, name)
	if err := os.Rename(tmp, finalPath); err != nil {
		return Checkpoint{}, err
	}
	_, fsha, err := manifest.HashFile(finalPath)
	if err != nil {
		return Checkpoint{}, err
	}

	keyID := manifest.KeyID(x.Key.Public().(ed25519.PublicKey))
	cp := Checkpoint{
		TenantID:  tenantID.String(),
		Seq:       headSeq,
		Hash:      headHash,
		FromSeq:   fromSeq,
		File:      name,
		FileSHA:   fsha,
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		KeyID:     keyID,
	}
	cp.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(x.Key, cp.payload()))
	if err := AppendCheckpointLine(filepath.Join(tDir, "checkpoints.jsonl"), cp); err != nil {
		return Checkpoint{}, err
	}

	if err := x.DB.InTenant(ctx, tenantID, func(ctx context.Context, tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `
			insert into audit_export_checkpoints (tenant_id, last_seq, last_hash, key_id, updated_at)
			values ($1,$2,$3,$4,now())
			on conflict (tenant_id) do update set
				last_seq = $2, last_hash = $3, key_id = $4, updated_at = now()`,
			tenantID, headSeq, headHash, keyID)
		return err
	}); err != nil {
		return Checkpoint{}, err
	}
	return cp, nil
}

// AppendCheckpointLine appends one Checkpoint to checkpoints.jsonl and syncs.
func AppendCheckpointLine(path string, cp Checkpoint) error {
	line, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	cf, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640) // #nosec G302 -- audit export files are group-readable for the archive operator, never secret
	if err != nil {
		return err
	}
	_, werr := cf.Write(append(line, '\n'))
	serr := cf.Sync()
	cerr := cf.Close()
	if werr != nil {
		return werr
	}
	if serr != nil {
		return serr
	}
	return cerr
}

// Run exports every interval until ctx cancels.
func (x *Exporter) Run(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = 5 * time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := x.ExportAll(ctx); err != nil && x.Log != nil && ctx.Err() == nil {
			x.Log.Error("audit WORM export pass failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// VerifyReport summarizes offline WORM checkpoint verification (`dssonectl verify-audit`).
type VerifyReport struct {
	OK          bool     `json:"ok"`
	Checkpoints int      `json:"checkpoints"`
	Events      int64    `json:"events"`
	LastSeq     int64    `json:"last_seq"`
	Problems    []string `json:"problems,omitempty"`
}

// VerifyDir verifies signed checkpoints, exported file SHA-256 hashes, and hash-chain continuity.
func VerifyDir(dir string, pub ed25519.PublicKey) (VerifyReport, error) {
	rep := VerifyReport{}
	b, err := os.ReadFile(filepath.Join(dir, "checkpoints.jsonl"))
	if err != nil {
		return rep, err
	}
	var cps []Checkpoint
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var c Checkpoint
		if err := json.Unmarshal([]byte(line), &c); err != nil {
			rep.Problems = append(rep.Problems, "unparseable checkpoint line")
			continue
		}
		cps = append(cps, c)
	}
	sort.Slice(cps, func(i, j int) bool { return cps[i].Seq < cps[j].Seq })

	prevHash := ""
	var prevSeq int64
	for i, c := range cps {
		rep.Checkpoints++
		sig, _ := base64.StdEncoding.DecodeString(c.Signature)
		if len(sig) != ed25519.SignatureSize || !ed25519.Verify(pub, c.payload(), sig) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("checkpoint %d: invalid Ed25519 signature", c.Seq))
			continue
		}
		if i > 0 && c.FromSeq != prevSeq {
			rep.Problems = append(rep.Problems, fmt.Sprintf("checkpoint %d: sequence gap after %d", c.Seq, prevSeq))
		}
		expFile := filepath.Join(dir, filepath.Base(c.File))
		_, fsha, err := manifest.HashFile(expFile)
		if err != nil || !strings.EqualFold(fsha, c.FileSHA) {
			rep.Problems = append(rep.Problems, fmt.Sprintf("checkpoint %d: export file %s missing or tampered", c.Seq, c.File))
			continue
		}
		evs, err := readExportedEvents(expFile)
		if err != nil {
			rep.Problems = append(rep.Problems, err.Error())
			continue
		}
		for _, ev := range evs {
			if prevHash != "" && ev.PrevHash != prevHash {
				rep.Problems = append(rep.Problems, fmt.Sprintf("event %d: prev_hash break", ev.Seq))
			}
			prevHash = ev.RowHash
			rep.Events++
		}
		if len(evs) == 0 || evs[len(evs)-1].Seq != c.Seq || evs[len(evs)-1].RowHash != c.Hash {
			rep.Problems = append(rep.Problems, fmt.Sprintf("checkpoint %d: head event does not match checkpoint", c.Seq))
		}
		prevSeq = c.Seq
		rep.LastSeq = c.Seq
	}
	rep.OK = len(rep.Problems) == 0 && rep.Checkpoints > 0
	return rep, nil
}

func readExportedEvents(path string) ([]ExportedEvent, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ExportedEvent
	dec := json.NewDecoder(bytes.NewReader(b))
	for dec.More() {
		var e ExportedEvent
		if err := dec.Decode(&e); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		out = append(out, e)
	}
	return out, nil
}

func lastCheckpointSeq(dir string) int64 {
	b, err := os.ReadFile(filepath.Join(dir, "checkpoints.jsonl"))
	if err != nil {
		return 0
	}
	var last int64
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var c Checkpoint
		if json.Unmarshal([]byte(line), &c) == nil && c.Seq > last {
			last = c.Seq
		}
	}
	return last
}
