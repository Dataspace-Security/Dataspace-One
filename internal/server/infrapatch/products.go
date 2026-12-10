package infrapatch

import (
	"regexp"
	"strconv"
	"strings"
)

// Categories of infrastructure (the console's four pages, plus microcode,
// which is shown with the servers it runs on).
const (
	CatDatabase   = "database"
	CatWeb        = "web"
	CatMicrocode  = "microcode"
	CatHypervisor = "hypervisor"
	CatNetwork    = "network"
)

// Product is one thing infrastructure patching knows how to recognise.
type Product struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Category string `json:"category"`
	// Packages are the OS package names (Linux "pkg" inventory) the product
	// comes in; a server whose agent cannot run the product's own version
	// flag is still recognised from its package. A trailing "*" is a prefix
	// (postgresql-16, postgresql16-server).
	Packages []string `json:"packages,omitempty"`
	// ConfigTest is the command a patch script must run before restarting
	// the service (shown on the change form; the script library holds the
	// script itself).
	ConfigTest string `json:"config_test,omitempty"`
}

// Products is the closed list, in the console's order.
var Products = []Product{
	{Key: "postgresql", Name: "PostgreSQL", Category: CatDatabase, Packages: []string{"postgresql-1*", "postgresql1*-server", "postgresql-server"}},
	{Key: "mysql", Name: "MySQL", Category: CatDatabase, Packages: []string{"mysql-server", "mysql-community-server", "mysql-server-8*"}},
	{Key: "mariadb", Name: "MariaDB", Category: CatDatabase, Packages: []string{"mariadb-server", "MariaDB-server"}},
	{Key: "sqlserver", Name: "Microsoft SQL Server", Category: CatDatabase, Packages: []string{"mssql-server"}},
	{Key: "mongodb", Name: "MongoDB", Category: CatDatabase, Packages: []string{"mongodb-org-server"}},
	{Key: "redis", Name: "Redis", Category: CatDatabase, Packages: []string{"redis-server", "redis"}},

	{Key: "nginx", Name: "Nginx", Category: CatWeb, Packages: []string{"nginx", "nginx-core"}, ConfigTest: "nginx -t"},
	{Key: "httpd", Name: "Apache httpd", Category: CatWeb, Packages: []string{"apache2", "httpd"}, ConfigTest: "apachectl configtest"},
	{Key: "iis", Name: "IIS", Category: CatWeb},
	{Key: "tomcat", Name: "Apache Tomcat", Category: CatWeb, Packages: []string{"tomcat9", "tomcat10", "tomcat"}},
	{Key: "haproxy", Name: "HAProxy", Category: CatWeb, Packages: []string{"haproxy"}, ConfigTest: "haproxy -c -f /etc/haproxy/haproxy.cfg"},
	{Key: "envoy", Name: "Envoy", Category: CatWeb, Packages: []string{"envoy"}, ConfigTest: "envoy --mode validate -c <config>"},
	{Key: "rabbitmq", Name: "RabbitMQ", Category: CatWeb, Packages: []string{"rabbitmq-server"}},
	{Key: "kafka", Name: "Apache Kafka", Category: CatWeb},

	{Key: "microcode", Name: "CPU microcode", Category: CatMicrocode,
		Packages: []string{"intel-microcode", "amd64-microcode", "microcode_ctl", "linux-firmware", "ucode-intel", "kernel-firmware-intel"}},

	{Key: "esxi", Name: "VMware ESXi", Category: CatHypervisor},
	{Key: "hyper-v", Name: "Microsoft Hyper-V", Category: CatHypervisor},
	{Key: "proxmox-ve", Name: "Proxmox VE", Category: CatHypervisor, Packages: []string{"pve-manager"}},

	{Key: "fortios", Name: "Fortinet FortiOS", Category: CatNetwork},
	{Key: "panos", Name: "Palo Alto PAN-OS", Category: CatNetwork},
	{Key: "iosxe", Name: "Cisco IOS-XE", Category: CatNetwork},
	{Key: "network-other", Name: "Other network device (SSH)", Category: CatNetwork},
}

// ProductByKey finds a product.
func ProductByKey(key string) (Product, bool) {
	for _, p := range Products {
		if p.Key == key {
			return p, true
		}
	}
	return Product{}, false
}

// productForPackage maps an OS package name to a product key.
func productForPackage(name string) (Product, bool) {
	for _, p := range Products {
		for _, pat := range p.Packages {
			if pre, ok := strings.CutSuffix(pat, "*"); ok {
				if strings.HasPrefix(name, pre) {
					return p, true
				}
			} else if name == pat {
				return p, true
			}
		}
	}
	return Product{}, false
}

var numRe = regexp.MustCompile(`\d+`)

// upstreamVersion strips what a distribution adds to a version: an epoch
// ("1:"), the packaging revision ("-1ubuntu0.22.04.1", "+deb12u1"), and
// a vendor suffix ("-MariaDB"). 1:10.11.6-0+deb12u1 -> 10.11.6.
func upstreamVersion(v string) string {
	v = strings.TrimSpace(v)
	if i := strings.Index(v, ":"); i >= 0 && i < 4 {
		v = v[i+1:]
	}
	if i := strings.IndexAny(v, "-+~"); i > 0 {
		v = v[:i]
	}
	return strings.TrimPrefix(v, "v")
}

// CompareVersions compares two dotted versions numerically, segment by
// segment, after upstreamVersion; a missing segment counts as 0. Microcode
// revisions ("0xb6") compare as hex numbers. -1, 0 or 1.
func CompareVersions(a, b string) int {
	if ha, okA := hexRevision(a); okA {
		if hb, okB := hexRevision(b); okB {
			switch {
			case ha < hb:
				return -1
			case ha > hb:
				return 1
			}
			return 0
		}
	}
	as, bs := numRe.FindAllString(upstreamVersion(a), -1), numRe.FindAllString(upstreamVersion(b), -1)
	for i := 0; i < len(as) || i < len(bs); i++ {
		var x, y uint64
		if i < len(as) {
			x, _ = strconv.ParseUint(as[i], 10, 64)
		}
		if i < len(bs) {
			y, _ = strconv.ParseUint(bs[i], 10, 64)
		}
		switch {
		case x < y:
			return -1
		case x > y:
			return 1
		}
	}
	return 0
}

func hexRevision(s string) (uint64, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	rest, ok := strings.CutPrefix(s, "0x")
	if !ok || rest == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(rest, 16, 64)
	return n, err == nil
}
