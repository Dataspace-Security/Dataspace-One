package siem

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// CrowdStrike LogScale (Humio) HTTP Event Collector.
//
// LogScale documents an ingest that takes the same one-object-per-event body
// as Splunk HEC. The differences that are LogScale's, and not a second
// schema, are the path and the header: /api/v1/ingest/hec and
// Authorization: Bearer <ingest token>. Delivery uses the webhook client, so
// the reach check, the https rule, and the refusal of redirects are the ones
// a webhook already has. A failed send does not move the cursor, which is
// the retry the forwarder already does.

// KindLogScaleHEC is a LogScale HEC destination.
const KindLogScaleHEC = "logscale_hec"

const logscaleEventPath = "/api/v1/ingest/hec"

type logscaleSink struct {
	hook  *webhookSink
	url   string
	token string
}

func newLogScaleSink(d Destination) (Sink, error) {
	if len(d.Secret) == 0 {
		return nil, fmt.Errorf("siem: a LogScale HEC destination needs its ingest token")
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("siem: %q is not a URL", d.URL)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = logscaleEventPath
	}
	hook, err := newWebhookSink(Destination{Name: d.Name, URL: u.String(), Reach: d.Reach})
	if err != nil {
		return nil, err
	}
	return &logscaleSink{hook: hook.(*webhookSink), url: u.String(), token: string(d.Secret)}, nil
}

func (s *logscaleSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}
	body, err := hecBatch(host, events)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("User-Agent", Vendor+"-"+Product)
	resp, err := s.hook.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		return hecRefusal("LogScale HEC", resp.Status, reply)
	}
	return nil
}

func (s *logscaleSink) Close() error { return s.hook.Close() }
