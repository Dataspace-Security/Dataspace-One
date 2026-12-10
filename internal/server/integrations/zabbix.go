package integrations

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Zabbix: DSS One's health as Zabbix items.
//
// Two ways, the same item keys (deploy/monitoring/zabbix):
//
//   - Push: the Zabbix sender protocol to a server or proxy's trapper port
//     (10051). A "ZBXD" header, protocol flag 1, the little-endian length,
//     then {"request":"sender data","data":[{host,key,value,clock}]}; the
//     answer is the same header and {"response":"success","info":"processed:
//     N; failed: M; ..."}. Trapper items accept values only from the hosts in
//     their "allowed hosts" field, so a Zabbix administrator still decides
//     who may write. No TLS here: Zabbix's TLS is PSK or its own certificate
//     scheme, and this is for a server on the customer's own network.
//   - Pull: GET /api/v1/monitoring/zabbix, with an API key, from a Zabbix
//     HTTP agent item; the template's dependent items read the same keys out
//     of its JSON.

// HealthItem is one value.
type HealthItem struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// zabbixKeyRe is the subset of Zabbix's item key syntax DSS One uses.
var zabbixKeyRe = regexp.MustCompile(`^dssone\.[a-z0-9_.]{1,100}$`)

const zabbixHeader = "ZBXD\x01"

type zabbixData struct {
	Host  string `json:"host"`
	Key   string `json:"key"`
	Value string `json:"value"`
	Clock int64  `json:"clock"`
}

// zabbixFrame is one sender protocol packet.
func zabbixFrame(payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString(zabbixHeader)
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(payload)))
	b.Write(n[:])
	b.Write(payload)
	return b.Bytes()
}

// zabbixInfoRe reads the counters out of the server's info string.
var zabbixInfoRe = regexp.MustCompile(`processed: (\d+); failed: (\d+); total: (\d+)`)

// Push sends items for the connection's Zabbix host. A value Zabbix did not
// process (an item key not on the host, or a trapper item that does not
// allow DSS One's address) is an error naming how many failed.
func Push(ctx context.Context, c Conn, items []HealthItem) (string, error) {
	if c.Kind != KindZabbix {
		return "", errors.New("integrations: not a Zabbix connection")
	}
	if len(items) == 0 {
		return "", nil
	}
	clock := c.clock().Unix()
	data := make([]zabbixData, 0, len(items))
	for _, it := range items {
		if !zabbixKeyRe.MatchString(it.Key) {
			return "", fmt.Errorf("integrations: %q is not a DSS One item key", it.Key)
		}
		data = append(data, zabbixData{Host: c.Config.ZabbixHost, Key: it.Key, Value: it.Value, Clock: clock})
	}
	payload, err := json.Marshal(map[string]any{"request": "sender data", "data": data, "clock": clock})
	if err != nil {
		return "", err
	}

	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	conn, err := c.Reach.Dialer(5*time.Second).DialContext(dctx, "tcp", strings.TrimSpace(c.URL))
	if err != nil {
		return "", fmt.Errorf("integrations: could not reach Zabbix: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	if _, err := conn.Write(zabbixFrame(payload)); err != nil {
		return "", fmt.Errorf("integrations: sending to Zabbix failed: %w", err)
	}

	head := make([]byte, 13)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", fmt.Errorf("integrations: Zabbix closed the connection without an answer: %w", err)
	}
	if string(head[:4]) != "ZBXD" {
		return "", errors.New("integrations: the address answered, but not as a Zabbix server or proxy")
	}
	n := binary.LittleEndian.Uint64(head[5:13])
	if n > 64<<10 {
		return "", errors.New("integrations: the Zabbix answer was too large")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return "", fmt.Errorf("integrations: the Zabbix answer was cut short: %w", err)
	}
	var resp struct {
		Response string `json:"response"`
		Info     string `json:"info"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", errors.New("integrations: Zabbix answered with something that is not JSON")
	}
	if resp.Response != "success" {
		return "", fmt.Errorf("integrations: Zabbix refused the values: %s", resp.Info)
	}
	if m := zabbixInfoRe.FindStringSubmatch(resp.Info); m != nil {
		if failed, _ := strconv.Atoi(m[2]); failed > 0 {
			return resp.Info, fmt.Errorf("integrations: Zabbix processed %s of %s values; check that host %q has the DSS One template linked and that its trapper items allow this server's address",
				m[1], m[3], c.Config.ZabbixHost)
		}
	}
	return resp.Info, nil
}

func testZabbix(ctx context.Context, c Conn) (string, error) {
	info, err := Push(ctx, c, []HealthItem{{Key: "dssone.ping", Value: "1"}})
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("Connected to Zabbix; host %s accepted dssone.ping (%s).", c.Config.ZabbixHost, info), nil
}
