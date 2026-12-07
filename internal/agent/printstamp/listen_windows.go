//go:build windows

package printstamp

import (
	"bufio"
	"context"
	"log/slog"
	"net"
	"time"

	"github.com/Microsoft/go-winio"
)

// ListenNamedPipe accepts stamp ACKs from the print-path plugin and records
// successful stamps in cache. Blocks until ctx ends.
func ListenNamedPipe(ctx context.Context, cache *Cache, log *slog.Logger) error {
	if log == nil {
		log = slog.Default()
	}
	if cache == nil {
		cache = NewCache(0)
	}
	cfg := &winio.PipeConfig{
		// SYSTEM only: the print processor runs inside spoolsv.exe as SYSTEM.
		// Interactive admins no longer get a pipe to forge stamp ACKs on (R2).
		SecurityDescriptor: "D:P(A;;GA;;;SY)",
		MessageMode:        false,
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		l, err := winio.ListenPipe(PipeName, cfg)
		if err != nil {
			log.Warn("printstamp pipe listen failed", "err", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(5 * time.Second):
				continue
			}
		}
		err = servePipe(ctx, l, cache, log)
		_ = l.Close()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			log.Warn("printstamp pipe closed", "err", err)
		}
	}
}

func servePipe(ctx context.Context, l net.Listener, cache *Cache, log *slog.Logger) error {
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go handleConn(ctx, conn, cache, log)
	}
}

func handleConn(ctx context.Context, conn net.Conn, cache *Cache, log *slog.Logger) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	sc := bufio.NewScanner(conn)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for sc.Scan() {
		if ctx.Err() != nil {
			return
		}
		ack, err := ParseAck(sc.Bytes())
		if err != nil {
			log.Debug("printstamp ack refused", "err", err)
			continue
		}
		if !ack.OK {
			log.Info("printstamp failed", "printer", ack.Printer, "document", ack.Document, "detail", ack.Detail)
			continue
		}
		cache.Remember(ack.Printer, ack.Document, ack.User, time.Now())
		log.Info("printstamp ok", "printer", ack.Printer, "document", ack.Document, "line", ack.Line)
	}
}
