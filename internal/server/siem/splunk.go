package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Splunk HTTP Event Collector.
//
// Most bank and insurer SOCs run Splunk, and its HEC is how they expect a
// product to deliver: a URL, a token, and one JSON object per event on
// /services/collector/event, each carrying its own time, host, source and
// sourcetype so it lands searchable without a parsing app. Network rules are
// the webhook sink's (reach policy at connect time, no redirects, https
// except inside a customer's own network); the token is the destination's
// sealed secret.

// KindSplunkHEC is a Splunk HTTP Event Collector destination.
const KindSplunkHEC = "splunk_hec"

// splunkSourcetype is what a SOC searches on.
const splunkSourcetype = "dataspace:dlp:event"

// splunkEventPath is appended to a bare collector URL.
const splunkEventPath = "/services/collector/event"

type splunkSink struct {
	hook  *webhookSink
	url   string
	token string
}

func newSplunkSink(d Destination) (Sink, error) {
	if len(d.Secret) == 0 {
		return nil, fmt.Errorf("siem: a Splunk HEC destination needs its token")
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("siem: %q is not a URL", d.URL)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = splunkEventPath
	}
	hook, err := newWebhookSink(Destination{Name: d.Name, URL: u.String(), Reach: d.Reach})
	if err != nil {
		return nil, err
	}
	return &splunkSink{hook: hook.(*webhookSink), url: u.String(), token: string(d.Secret)}, nil
}

type splunkEvent struct {
	Time       float64     `json:"time"`
	Host       string      `json:"host"`
	Source     string      `json:"source"`
	Sourcetype string      `json:"sourcetype"`
	Event      store.Event `json:"event"`
}

func (s *splunkSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}
	// One object per event, newline-separated: HEC's batch format.
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, e := range events {
		at := e.OccurredAt
		if err := enc.Encode(splunkEvent{
			Time:       float64(at.UnixMilli()) / 1000,
			Host:       host,
			Source:     Vendor + "-" + Product,
			Sourcetype: splunkSourcetype,
			Event:      e,
		}); err != nil {
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Splunk "+s.token)
	req.Header.Set("User-Agent", Vendor+"-"+Product)

	resp, err := s.hook.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode >= 300 {
		// HEC says why ("Invalid token", "Incorrect index"); that is what the
		// console should show on the destination.
		var r struct {
			Text string `json:"text"`
			Code int    `json:"code"`
		}
		if json.Unmarshal(reply, &r) == nil && r.Text != "" {
			return fmt.Errorf("siem: Splunk HEC refused the batch: %s (code %d, %s)", r.Text, r.Code, resp.Status)
		}
		return fmt.Errorf("siem: Splunk HEC returned %s: %s", resp.Status, strings.TrimSpace(string(reply)))
	}
	return nil
}

func (s *splunkSink) Close() error { return s.hook.Close() }
