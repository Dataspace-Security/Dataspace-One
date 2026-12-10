package siem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/dataspace-security/dssone/internal/server/store"
)

// Elastic Security: the Elasticsearch bulk API.
//
// Events are written to a data stream named the way Elastic Agent
// integrations name theirs (logs-<dataset>-<namespace>, by default
// logs-dssone.events-default), so Elastic Security's detection rules and the
// Discover data view pick them up from the logs-* pattern with no index
// template of our own, and the fields are ECS where ECS has a name for the
// concept (@timestamp, event.*, host.name, user.name, file.path, rule.name)
// so its prebuilt views read them. Our own fields sit under dssone.*.
//
// Auth is an Elasticsearch API key, sent as "Authorization: ApiKey <key>",
// where the key is the encoded form Kibana shows when the key is created
// (base64 of id:api_key). It needs create_doc on the data stream and
// nothing else. Network rules are the webhook sink's.

// KindElastic is an Elasticsearch / Elastic Security destination.
const KindElastic = "elastic"

// ElasticConfig is an Elastic destination's non-secret settings.
type ElasticConfig struct {
	// Index is the data stream (or index) written to.
	Index string `json:"index"`
}

// DefaultElasticIndex follows the Elastic Agent data stream naming scheme.
const DefaultElasticIndex = "logs-dssone.events-default"

// elasticIndexRe is Elasticsearch's own index name rule, narrowed: lower
// case, no leading - _ +, none of \ / * ? " < > | space , #.
var elasticIndexRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,199}$`)

// ParseElasticConfig reads and normalises an Elastic destination's settings.
func ParseElasticConfig(raw json.RawMessage) (ElasticConfig, error) {
	var c ElasticConfig
	if len(raw) > 0 && string(raw) != "null" {
		if err := json.Unmarshal(raw, &c); err != nil {
			return c, errors.New("siem: Elastic settings are not valid JSON")
		}
	}
	c.Index = strings.TrimSpace(c.Index)
	if c.Index == "" {
		c.Index = DefaultElasticIndex
	}
	if !elasticIndexRe.MatchString(c.Index) {
		return c, errors.New("siem: the Elastic index is a lower-case data stream or index name, like logs-dssone.events-default")
	}
	return c, nil
}

type elasticSink struct {
	hook  *webhookSink
	url   string
	index string
	key   string
}

func newElasticSink(d Destination) (Sink, error) {
	if len(d.Secret) == 0 {
		return nil, errors.New("siem: an Elastic destination needs its API key")
	}
	cfg, err := ParseElasticConfig(d.Config)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(d.URL)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("siem: %q is not a URL", d.URL)
	}
	if u.User != nil {
		return nil, errors.New("siem: the Elastic URL must not carry credentials")
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/_bulk"
	u.RawQuery, u.Fragment = "", ""
	hook, err := newWebhookSink(Destination{Name: d.Name, URL: u.String(), Reach: d.Reach})
	if err != nil {
		return nil, err
	}
	return &elasticSink{hook: hook.(*webhookSink), url: u.String(), index: cfg.Index, key: string(d.Secret)}, nil
}

// ecsEvent is one document. Field names follow ECS 8.
type ecsEvent struct {
	Timestamp string `json:"@timestamp"`
	ECS       struct {
		Version string `json:"version"`
	} `json:"ecs"`
	DataStream *struct {
		Type      string `json:"type"`
		Dataset   string `json:"dataset"`
		Namespace string `json:"namespace"`
	} `json:"data_stream,omitempty"`
	Event struct {
		Kind     string   `json:"kind"`
		Category []string `json:"category"`
		Type     []string `json:"type"`
		Action   string   `json:"action"`
		Outcome  string   `json:"outcome"`
		ID       string   `json:"id"`
		Severity int      `json:"severity"`
		Risk     int      `json:"risk_score"`
		Module   string   `json:"module"`
		Dataset  string   `json:"dataset"`
	} `json:"event"`
	Observer struct {
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
		Type    string `json:"type"`
	} `json:"observer"`
	Host struct {
		Name string `json:"name,omitempty"`
		ID   string `json:"id"`
		OS   *struct {
			Name    string `json:"name,omitempty"`
			Version string `json:"version,omitempty"`
		} `json:"os,omitempty"`
	} `json:"host"`
	User *struct {
		Name string `json:"name"`
	} `json:"user,omitempty"`
	File *struct {
		Path string `json:"path"`
	} `json:"file,omitempty"`
	Destination *struct {
		Domain string `json:"domain"`
	} `json:"destination,omitempty"`
	DSSOne struct {
		Channel           string         `json:"channel"`
		Operation         string         `json:"operation,omitempty"`
		Verdict           string         `json:"verdict"`
		Label             string         `json:"label,omitempty"`
		Destination       string         `json:"destination,omitempty"`
		DestinationDetail string         `json:"destination_detail,omitempty"`
		IncidentID        string         `json:"incident_id,omitempty"`
		CorrelationID     string         `json:"correlation_id,omitempty"`
		Severity          string         `json:"severity,omitempty"`
		Detectors         map[string]int `json:"detectors,omitempty"`
		ExactRecords      int            `json:"exact_records,omitempty"`
		Sender            string         `json:"sender_host"`
	} `json:"dssone"`
}

// elasticDoc builds the ECS document for an event.
func elasticDoc(host, index string, e store.Event) ecsEvent {
	var d ecsEvent
	d.Timestamp = e.OccurredAt.UTC().Format("2006-01-02T15:04:05.000Z07:00")
	d.ECS.Version = "8.11.0"
	// A data stream named logs-<dataset>-<namespace> wants its own
	// data_stream fields to agree with the name.
	if parts := strings.SplitN(index, "-", 3); len(parts) == 3 && parts[0] == "logs" {
		d.DataStream = &struct {
			Type      string `json:"type"`
			Dataset   string `json:"dataset"`
			Namespace string `json:"namespace"`
		}{"logs", parts[1], parts[2]}
	}
	d.Event.Kind = "event"
	if e.RiskScore >= 61 {
		d.Event.Kind = "alert"
	}
	d.Event.Category = []string{"file"}
	d.Event.Type = []string{"access"}
	if e.Verdict == "block" || e.Verdict == "quarantine" {
		d.Event.Type = []string{"denied"}
	}
	d.Event.Action = signatureOf(e)
	d.Event.Outcome = "success"
	if e.Enforced {
		d.Event.Outcome = "failure"
	}
	d.Event.ID = e.EventID
	d.Event.Severity = Severity(e.RiskScore)
	d.Event.Risk = e.RiskScore
	d.Event.Module = "dssone"
	d.Event.Dataset = "dssone.events"
	d.Observer.Vendor, d.Observer.Product, d.Observer.Type = Vendor, Product, "dlp"
	d.Host.ID = e.DeviceID.String()
	if e.OS != "" {
		d.Host.OS = &struct {
			Name    string `json:"name,omitempty"`
			Version string `json:"version,omitempty"`
		}{e.OS, e.OSVersion}
	}
	if e.ActorUser != "" {
		d.User = &struct {
			Name string `json:"name"`
		}{e.ActorUser}
	}
	if e.ObjectPath != "" {
		d.File = &struct {
			Path string `json:"path"`
		}{e.ObjectPath}
	}
	d.DSSOne.Channel, d.DSSOne.Operation, d.DSSOne.Verdict = e.Channel, e.Operation, e.Verdict
	d.DSSOne.Label, d.DSSOne.Destination, d.DSSOne.DestinationDetail = e.Label, e.DestinationKind, e.DestinationDetail
	if e.IncidentID != nil {
		d.DSSOne.IncidentID = e.IncidentID.String()
	}
	d.DSSOne.CorrelationID, d.DSSOne.Severity = e.CorrelationID, e.Severity
	d.DSSOne.Detectors = decodeCounts(e.Matches)
	d.DSSOne.ExactRecords = exactRecordsOf(e)
	d.DSSOne.Sender = host
	return d
}

func (s *elasticSink) Send(ctx context.Context, host string, events []store.Event) error {
	if len(events) == 0 {
		return nil
	}
	var body bytes.Buffer
	enc := json.NewEncoder(&body)
	for _, e := range events {
		// "create", not "index": a data stream accepts only create, and the
		// _id is the event's own id so a retried batch is not stored twice.
		if err := enc.Encode(map[string]any{"create": map[string]string{"_index": s.index, "_id": e.ID.String()}}); err != nil {
			return err
		}
		if err := enc.Encode(elasticDoc(host, s.index, e)); err != nil {
			return err
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Authorization", "ApiKey "+s.key)
	req.Header.Set("User-Agent", Vendor+"-"+Product)
	resp, err := s.hook.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	reply, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var r struct {
			Error struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		}
		if json.Unmarshal(reply, &r) == nil && r.Error.Reason != "" {
			return fmt.Errorf("siem: Elasticsearch refused the batch: %s (%s, %s)", r.Error.Reason, r.Error.Type, resp.Status)
		}
		return fmt.Errorf("siem: Elasticsearch returned %s", resp.Status)
	}
	return bulkErrors(reply)
}

// bulkErrors reads a 200 bulk answer: Elasticsearch accepts the request and
// reports per-document failures inside it. A 409 on create is a document
// already stored (a retried batch) and counts as delivered.
func bulkErrors(reply []byte) error {
	var r struct {
		Errors bool `json:"errors"`
		Items  []map[string]struct {
			Status int `json:"status"`
			Error  *struct {
				Type   string `json:"type"`
				Reason string `json:"reason"`
			} `json:"error"`
		} `json:"items"`
	}
	if err := json.Unmarshal(reply, &r); err != nil {
		return errors.New("siem: Elasticsearch answered with something that is not a bulk response")
	}
	if !r.Errors {
		return nil
	}
	failed := 0
	var first string
	for _, it := range r.Items {
		for _, op := range it {
			if op.Error == nil || op.Status == http.StatusConflict {
				continue
			}
			failed++
			if first == "" {
				first = op.Error.Type + ": " + op.Error.Reason
			}
		}
	}
	if failed == 0 {
		return nil
	}
	return fmt.Errorf("siem: Elasticsearch refused %d of %d events: %s", failed, len(r.Items), first)
}

func (s *elasticSink) Close() error { return s.hook.Close() }
