package cloud

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/dataspace-security/dssone/internal/server/discovery"
)

// readAWS lists EC2 instances (not terminated) in the configured regions, or
// every region enabled for the account. The credential needs
// ec2:DescribeInstances and ec2:DescribeRegions only. Location is the
// region; department a Department or CostCenter tag.
func (r *Reader) readAWS(ctx context.Context, cfg Config, secret string) ([]discovery.Asset, error) {
	regions := cfg.Regions
	if len(regions) == 0 {
		var body struct {
			Regions []struct {
				Name string `xml:"regionName"`
			} `xml:"regionInfo>item"`
		}
		if err := r.ec2(ctx, "us-east-1", cfg.AccessKeyID, secret, url.Values{"Action": {"DescribeRegions"}}, &body); err != nil {
			return nil, err
		}
		for _, rg := range body.Regions {
			if regionOK(rg.Name) {
				regions = append(regions, rg.Name)
			}
		}
	}
	var out []discovery.Asset
	pages := 0
	for _, region := range regions {
		token := ""
		for first := true; (first || token != "") && pages < MaxPages; first, pages = false, pages+1 {
			q := url.Values{"Action": {"DescribeInstances"}, "MaxResults": {"1000"}}
			if token != "" {
				q.Set("NextToken", token)
			}
			var body struct {
				Reservations []struct {
					Instances []struct {
						ID       string `xml:"instanceId"`
						State    string `xml:"instanceState>name"`
						DNS      string `xml:"privateDnsName"`
						IP       string `xml:"privateIpAddress"`
						Platform string `xml:"platformDetails"`
						Tags     []struct {
							Key   string `xml:"key"`
							Value string `xml:"value"`
						} `xml:"tagSet>item"`
					} `xml:"instancesSet>item"`
				} `xml:"reservationSet>item"`
				NextToken string `xml:"nextToken"`
			}
			if err := r.ec2(ctx, region, cfg.AccessKeyID, secret, q, &body); err != nil {
				return nil, err
			}
			for _, res := range body.Reservations {
				for _, in := range res.Instances {
					if in.State == "terminated" || in.State == "shutting-down" {
						continue
					}
					tags := map[string]string{}
					for _, t := range in.Tags {
						tags[t.Key] = t.Value
					}
					name := tag(tags, "Name")
					if name == "" {
						name = in.DNS
					}
					out = append(out, discovery.Asset{SourceRef: in.ID, Hostname: name, OS: in.Platform,
						IPAddress: in.IP, Location: region,
						Department: tag(tags, "Department", "CostCenter", "cost-center", "Team")})
				}
			}
			if len(out) > MaxAssets {
				return out[:MaxAssets], nil
			}
			token = body.NextToken
		}
	}
	return out, nil
}

// ec2 makes one signed EC2 Query API GET and decodes the XML answer.
func (r *Reader) ec2(ctx context.Context, region, keyID, secret string, q url.Values, out any) error {
	q.Set("Version", "2016-11-15")
	host := "ec2." + region + ".amazonaws.com"
	base := r.host("ec2", "https://"+host)
	u, err := url.Parse(base + "/")
	if err != nil {
		return err
	}
	u.RawQuery = canonicalQuery(q)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	signV4(req, keyID, secret, region, "ec2", r.clock().UTC())
	resp, err := r.client().Do(req)
	if err != nil {
		return fmt.Errorf("cloud: request failed: %w", scrub(err))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if len(body) > maxBody {
		return errors.New("cloud: a page was larger than 32 MB")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("cloud: EC2 in %s answered %s", region, resp.Status)
	}
	if err := xml.Unmarshal(body, out); err != nil {
		return fmt.Errorf("cloud: EC2 in %s answered with something that is not the expected list", region)
	}
	return nil
}

// canonicalQuery is the query in SigV4's canonical form: keys sorted, both
// sides percent-encoded with %20 for space.
func canonicalQuery(q url.Values) string {
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, awsEscape(k)+"="+awsEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

func awsEscape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

// signV4 signs a GET with AWS Signature Version 4.
func signV4(req *http.Request, keyID, secret, region, service string, now time.Time) {
	amzDate := now.Format("20060102T150405Z")
	day := now.Format("20060102")
	req.Header.Set("X-Amz-Date", amzDate)
	payload := sha256Hex(nil)
	canonical := strings.Join([]string{
		req.Method,
		"/",
		req.URL.RawQuery,
		"host:" + req.URL.Host + "\n" + "x-amz-date:" + amzDate + "\n",
		"host;x-amz-date",
		payload,
	}, "\n")
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256Hex([]byte(canonical))
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+keyID+"/"+scope+
		", SignedHeaders=host;x-amz-date, Signature="+sig)
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}
