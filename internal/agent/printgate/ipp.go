package printgate

// A small IPP/1.1 client: the handful of operations the CUPS side needs,
// encoded by hand (RFC 8010) so the agent carries no CUPS library and no C.

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"
)

// IPP operation ids.
const (
	opCancelJob        = 0x0008
	opGetJobAttributes = 0x0009
	opGetJobs          = 0x000A
	opHoldJob          = 0x000C
	opReleaseJob       = 0x000D
	opCUPSGetPrinters  = 0x4002
)

// IPP tags.
const (
	tagOperation = 0x01
	tagJob       = 0x02
	tagEnd       = 0x03
	tagPrinter   = 0x04
	tagInteger   = 0x21
	tagBoolean   = 0x22
	tagEnum      = 0x23
	tagKeyword   = 0x44
	tagURI       = 0x45
	tagCharset   = 0x47
	tagLanguage  = 0x48
	tagName      = 0x42
)

// ippAttr is one attribute to send.
type ippAttr struct {
	tag    byte
	name   string
	values []any // string or int32
}

// encodeIPP builds a request.
func encodeIPP(op uint16, reqID uint32, attrs []ippAttr) []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 0})
	_ = binary.Write(&b, binary.BigEndian, op)
	_ = binary.Write(&b, binary.BigEndian, reqID)
	b.WriteByte(tagOperation)
	all := append([]ippAttr{
		{tagCharset, "attributes-charset", []any{"utf-8"}},
		{tagLanguage, "attributes-natural-language", []any{"en"}},
	}, attrs...)
	for _, a := range all {
		for i, v := range a.values {
			b.WriteByte(a.tag)
			name := a.name
			if i > 0 {
				name = "" // an additional value of the same attribute
			}
			_ = binary.Write(&b, binary.BigEndian, uint16(len(name)))
			b.WriteString(name)
			switch x := v.(type) {
			case int32:
				_ = binary.Write(&b, binary.BigEndian, uint16(4))
				_ = binary.Write(&b, binary.BigEndian, x)
			case string:
				_ = binary.Write(&b, binary.BigEndian, uint16(len(x)))
				b.WriteString(x)
			}
		}
	}
	b.WriteByte(tagEnd)
	return b.Bytes()
}

// ippGroup is one attribute group of a response: name -> values (strings
// for text-like values, int for integers and enums, "true"/"false" for
// booleans).
type ippGroup struct {
	tag   byte
	attrs map[string][]any
}

func (g ippGroup) str(name string) string {
	if v := g.attrs[name]; len(v) > 0 {
		if s, ok := v[0].(string); ok {
			return s
		}
	}
	return ""
}

func (g ippGroup) num(name string) int {
	if v := g.attrs[name]; len(v) > 0 {
		if n, ok := v[0].(int); ok {
			return n
		}
	}
	return 0
}

// decodeIPP reads a response: its status and its groups.
func decodeIPP(data []byte) (status uint16, groups []ippGroup, err error) {
	if len(data) < 9 {
		return 0, nil, errors.New("ipp: short response")
	}
	status = binary.BigEndian.Uint16(data[2:4])
	p := 8
	var cur *ippGroup
	last := ""
	for p < len(data) {
		tag := data[p]
		p++
		if tag == tagEnd {
			break
		}
		if tag < 0x10 {
			groups = append(groups, ippGroup{tag: tag, attrs: map[string][]any{}})
			cur, last = &groups[len(groups)-1], ""
			continue
		}
		if p+2 > len(data) {
			return status, groups, errors.New("ipp: truncated name length")
		}
		nl := int(binary.BigEndian.Uint16(data[p:]))
		p += 2
		if p+nl+2 > len(data) {
			return status, groups, errors.New("ipp: truncated name")
		}
		name := string(data[p : p+nl])
		p += nl
		vl := int(binary.BigEndian.Uint16(data[p:]))
		p += 2
		if p+vl > len(data) {
			return status, groups, errors.New("ipp: truncated value")
		}
		raw := data[p : p+vl]
		p += vl
		if name == "" {
			name = last
		}
		last = name
		if cur == nil {
			continue
		}
		var v any
		switch tag {
		case tagInteger, tagEnum:
			if len(raw) == 4 {
				v = int(int32(binary.BigEndian.Uint32(raw)))
			}
		case tagBoolean:
			v = strconv.FormatBool(len(raw) == 1 && raw[0] != 0)
		default:
			if tag >= 0x30 && tag < 0x40 {
				continue // octet-string kinds (dates, ranges): not needed
			}
			v = string(raw)
		}
		if v != nil {
			cur.attrs[name] = append(cur.attrs[name], v)
		}
	}
	return status, groups, nil
}

// ippClient talks to the local cupsd.
type ippClient struct {
	http *http.Client
	// base is the URL requests are posted to; printer URIs inside requests
	// always name localhost.
	base  string
	user  string
	reqID uint32
}

// newIPPClient connects over cupsd's local socket when it exists -- CUPS
// then knows the caller is root from the socket's peer credentials, which
// is what lets it release and cancel other people's jobs -- and over
// localhost:631 otherwise.
func newIPPClient(socket string) *ippClient {
	tr := &http.Transport{}
	base := "http://localhost:631/"
	if socket != "" {
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}
	}
	return &ippClient{http: &http.Client{Transport: tr, Timeout: 15 * time.Second}, base: base, user: "root"}
}

func (c *ippClient) do(ctx context.Context, path string, op uint16, attrs []ippAttr) ([]ippGroup, error) {
	c.reqID++
	attrs = append(attrs, ippAttr{tagName, "requesting-user-name", []any{c.user}})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, bytes.NewReader(encodeIPP(op, c.reqID, attrs)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/ipp")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipp: http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	status, groups, err := decodeIPP(body)
	if err != nil {
		return nil, err
	}
	// successful-ok and its two informational variants.
	if status == ippNotFound {
		return groups, errIPPNotFound
	}
	if status > 0x0002 {
		return groups, fmt.Errorf("ipp: status 0x%04x", status)
	}
	return groups, nil
}

// ippNotFound is client-error-not-found. CUPS answers CUPS-Get-Printers and
// Get-Jobs with it when no printer is set up: an empty answer, not a failure.
const ippNotFound = 0x0406

var errIPPNotFound = fmt.Errorf("ipp: status 0x%04x (not found)", ippNotFound)

// jobOp holds, releases or cancels one job.
func (c *ippClient) jobOp(ctx context.Context, op uint16, id int) error {
	_, err := c.do(ctx, "", op, []ippAttr{
		{tagURI, "job-uri", []any{"ipp://localhost/jobs/" + strconv.Itoa(id)}},
	})
	return err
}
