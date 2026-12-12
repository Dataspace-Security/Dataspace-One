package connectors

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// The database connector (PRD 1.1): samples the configured tables' columns
// and classifies each column with the detection engine. It connects with a
// read-only account the customer creates, and it asks Postgres to hold it to
// that as well: every session is default_transaction_read_only, each query
// runs in a READ ONLY transaction, and statements time out. Only the named
// tables are read, at most row_cap rows each, and only columns whose type
// can hold text or numbers.
//
// A finding is a column: "customers.pan holds PAN numbers". The values are
// inspected in memory and never stored. Ownership is the table's owner role;
// there is no sharing to report, so exposure is left empty.

// maxColumns bounds the columns read per table.
const maxColumns = 200

type postgres struct {
	cfg    Config
	env    *Env
	secret string
	// connect is replaceable in tests.
	connect func(ctx context.Context) (*pgx.Conn, error)
}

func newPostgres(cfg Config, secret string, env *Env) *postgres {
	p := &postgres{cfg: cfg, env: env, secret: secret}
	p.connect = p.dial
	return p
}

func (p *postgres) Resumable() bool { return false }

func (p *postgres) dial(ctx context.Context) (*pgx.Conn, error) {
	u := url.URL{Scheme: "postgres", Host: net.JoinHostPort(p.cfg.Host, strconv.Itoa(p.cfg.Port)), Path: "/" + p.cfg.Database}
	conf, err := pgx.ParseConfig(u.String() + "?sslmode=disable")
	if err != nil {
		return nil, errors.New("connectors: the database address is not usable")
	}
	conf.User, conf.Password = p.cfg.Username, p.secret
	conf.ConnectTimeout = 15 * time.Second
	switch p.cfg.TLS {
	case "disable":
		conf.TLSConfig = nil
	case "verify-full":
		conf.TLSConfig = &tls.Config{ServerName: p.cfg.Host, MinVersion: tls.VersionTLS12}
	default: // require: encrypted, certificate not checked (libpq's meaning)
		conf.TLSConfig = &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} // #nosec G402 -- sslmode=require semantics (encrypt, do not verify), chosen by the admin
	}
	conf.Fallbacks = nil
	// The SSRF guard on the address actually dialled: in the hosted
	// service a database host is tenant input that must not reach our own
	// network.
	conf.DialFunc = p.env.Reach.DialContext(15 * time.Second)
	conf.RuntimeParams["application_name"] = "dssone-discovery"
	conf.RuntimeParams["default_transaction_read_only"] = "on"
	conf.RuntimeParams["statement_timeout"] = "30000"
	conn, err := pgx.ConnectConfig(ctx, conf)
	if err != nil {
		return nil, pgError(err)
	}
	return conn, nil
}

// pgError says why a connection or query failed without echoing the
// server's message, which can name objects or quote values.
func pgError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		switch pe.Code {
		case "28P01", "28000":
			return errors.New("connectors: the database refused the credential")
		case "42501":
			return errors.New("connectors: the account may not read a configured table")
		case "42P01":
			return errors.New("connectors: a configured table does not exist")
		case "3D000":
			return errors.New("connectors: the database does not exist")
		case "57014":
			return errors.New("connectors: the sample query timed out")
		}
		return fmt.Errorf("connectors: the database answered with error %s", pe.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errors.New("connectors: the database did not answer in time")
	}
	return errors.New("connectors: could not connect to the database")
}

func (p *postgres) Test(ctx context.Context) error {
	conn, err := p.connect(ctx)
	if err != nil {
		return err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	var one int
	if err := conn.QueryRow(ctx, "select 1").Scan(&one); err != nil {
		return pgError(err)
	}
	return nil
}

// sampleable reports whether a column type is worth reading as text.
func sampleable(dataType string) bool {
	switch dataType {
	case "bytea", "boolean", "date", "time without time zone", "time with time zone",
		"timestamp without time zone", "timestamp with time zone", "interval", "tsvector",
		"point", "line", "box", "polygon", "circle", "uuid", "bit", "bit varying", "oid":
		return false
	}
	return true
}

func (p *postgres) Sync(ctx context.Context, _ Cursor, emit func(Item) error) (Cursor, Progress, error) {
	conn, err := p.connect(ctx)
	if err != nil {
		return Cursor{}, Progress{}, err
	}
	defer conn.Close(context.WithoutCancel(ctx))
	for _, t := range p.cfg.Tables {
		schema, table, _ := splitTable(t)
		items, err := p.sampleTable(ctx, conn, schema, table)
		if err != nil {
			return Cursor{}, Progress{}, err
		}
		for _, it := range items {
			if err := emit(it); err != nil {
				return Cursor{}, Progress{}, err
			}
		}
	}
	return Cursor{}, Progress{Full: true, Complete: true}, nil
}

func (p *postgres) sampleTable(ctx context.Context, conn *pgx.Conn, schema, table string) ([]Item, error) {
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, pgError(err)
	}
	defer tx.Rollback(context.WithoutCancel(ctx))

	var owner string
	if err := tx.QueryRow(ctx, `select tableowner from pg_tables where schemaname = $1 and tablename = $2`,
		schema, table).Scan(&owner); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("connectors: table %s.%s does not exist or is not visible to the account", schema, table)
		}
		return nil, pgError(err)
	}
	rows, err := tx.Query(ctx, `
		select column_name, data_type from information_schema.columns
		where table_schema = $1 and table_name = $2 order by ordinal_position`, schema, table)
	if err != nil {
		return nil, pgError(err)
	}
	var cols []string
	for rows.Next() {
		var name, typ string
		if err := rows.Scan(&name, &typ); err != nil {
			rows.Close()
			return nil, pgError(err)
		}
		if sampleable(typ) && len(cols) < maxColumns {
			cols = append(cols, name)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, pgError(err)
	}
	if len(cols) == 0 {
		return nil, nil
	}
	sel := make([]string, len(cols))
	for i, c := range cols {
		sel[i] = pgx.Identifier{c}.Sanitize() + "::text"
	}
	q := "select " + strings.Join(sel, ", ") + " from " + pgx.Identifier{schema, table}.Sanitize() + " limit $1"
	data, err := tx.Query(ctx, q, p.cfg.RowCap)
	if err != nil {
		return nil, pgError(err)
	}
	defer data.Close()
	// One text per column: the column name as a header line (the detection
	// engine reads a header as context, as it does for a CSV), then each
	// value followed by a newline. A value's own newlines are kept: a PEM
	// key or a postal address spans lines, and flattening it to one line
	// hides it from patterns that expect the line break. Findings are per
	// column, so this does not change what a match is attributed to.
	texts := make([]strings.Builder, len(cols))
	for i, c := range cols {
		texts[i].WriteString(c + "\n")
	}
	for data.Next() {
		vals := make([]*string, len(cols))
		dest := make([]any, len(cols))
		for i := range vals {
			dest[i] = &vals[i]
		}
		if err := data.Scan(dest...); err != nil {
			return nil, pgError(err)
		}
		for i, v := range vals {
			if v != nil && texts[i].Len() < 1<<20 {
				texts[i].WriteString(*v + "\n")
			}
		}
	}
	if err := data.Err(); err != nil {
		return nil, pgError(err)
	}
	out := make([]Item, 0, len(cols))
	for i, c := range cols {
		content := []byte(texts[i].String())
		out = append(out, Item{
			Ref:     schema + "." + table + "." + c,
			Path:    "postgres://" + p.cfg.Host + "/" + p.cfg.Database + "/" + schema + "." + table + " (column " + c + ")",
			Size:    int64(len(content)),
			Owner:   owner,
			Content: content,
		})
	}
	return out, nil
}

func (p *postgres) Download(_ context.Context, it Item, limit int64) ([]byte, bool, error) {
	if int64(len(it.Content)) > limit {
		return it.Content[:limit], true, nil
	}
	return it.Content, false, nil
}

func (p *postgres) Shares(context.Context, string, string) ([]Share, error) { return nil, nil }
