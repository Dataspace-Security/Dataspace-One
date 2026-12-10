package agent

import (
	"context"
	"errors"
	"testing"

	patchtypes "github.com/dataspace-security/dssone/internal/agent/patch/patchtypes"
)

func infraFakeEnv(r *fakeRunner, files map[string]string, globs map[string][]string) infraEnv {
	return infraEnv{
		run: r,
		readFile: func(p string) ([]byte, error) {
			if b, ok := files[p]; ok {
				return []byte(b), nil
			}
			return nil, errors.New("no such file")
		},
		glob: func(p string) ([]string, error) { return globs[p], nil },
	}
}

func itemOf(items []patchtypes.InventoryItem, kind, id string) (patchtypes.InventoryItem, bool) {
	for _, it := range items {
		if it.Kind == kind && it.ID == id {
			return it, true
		}
	}
	return patchtypes.InventoryItem{}, false
}

const cpuinfo = `processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 140
model name	: 11th Gen Intel(R) Core(TM) i7-1185G7 @ 3.00GHz
stepping	: 1
microcode	: 0xB6

processor	: 1
vendor_id	: GenuineIntel
cpu family	: 6
model		: 140
model name	: 11th Gen Intel(R) Core(TM) i7-1185G7 @ 3.00GHz
stepping	: 1
microcode	: 0xb6
`

// Every reader is exercised against a fake host: the tools answer with real
// output shapes, and what is absent adds nothing.
func TestLinuxInfraInventoryDetectsEnginesAndMiddleware(t *testing.T) {
	r := newFakeRunner("mariadbd", "redis-server", "nginx", "httpd", "haproxy", "pveversion").
		on("/usr/lib/postgresql/16/bin/postgres --version", fakeAnswer{out: "postgres (PostgreSQL) 16.2 (Ubuntu 16.2-1.pgdg22.04+1)\n"}).
		on("mariadbd --version", fakeAnswer{out: "/usr/sbin/mariadbd  Ver 10.11.6-MariaDB-0+deb12u1 for debian-linux-gnu on x86_64\n"}).
		on("redis-server --version", fakeAnswer{out: "Redis server v=7.2.4 sha=00000000:0 malloc=jemalloc-5.3.0 bits=64\n"}).
		on("nginx -v", fakeAnswer{out: "nginx version: nginx/1.24.0 (Ubuntu)\n"}).
		on("httpd -v", fakeAnswer{out: "Server version: Apache/2.4.58 (Unix)\n"}).
		on("haproxy -v", fakeAnswer{out: "HAProxy version 2.8.5-1ubuntu3 2023/12/13 - https://haproxy.org/\n"}).
		on("pveversion", fakeAnswer{out: "pve-manager/8.1.4/ec5affc9e41f1d79 (running kernel: 6.5.11-8-pve)\n"})
	env := infraFakeEnv(r,
		map[string]string{
			"/proc/cpuinfo":              cpuinfo,
			"/opt/tomcat9/RELEASE-NOTES": "                     Apache Tomcat Version 9.0.85\n",
		},
		map[string][]string{
			"/usr/lib/postgresql/*/bin/postgres": {"/usr/lib/postgresql/16/bin/postgres"},
			"/opt/tomcat*/RELEASE-NOTES":         {"/opt/tomcat9/RELEASE-NOTES"},
			"/opt/kafka*/libs/kafka_*.jar":       {"/opt/kafka/libs/kafka_2.13-3.6.1.jar"},
		})
	items := linuxInfraInventory(context.Background(), env)

	want := []struct{ kind, id, version string }{
		{kindInfraDB, "postgresql", "16.2"},
		{kindInfraDB, "mariadb", "10.11.6"},
		{kindInfraDB, "redis", "7.2.4"},
		{kindInfraWeb, "nginx", "1.24.0"},
		{kindInfraWeb, "httpd", "2.4.58"},
		{kindInfraWeb, "haproxy", "2.8.5"},
		{kindInfraWeb, "tomcat", "9.0.85"},
		{kindInfraWeb, "kafka", "3.6.1"},
		{kindMicrocode, "GenuineIntel-6-140-1", "0xb6"},
		{kindHypervisor, "proxmox-ve", "8.1.4"},
	}
	for _, w := range want {
		it, ok := itemOf(items, w.kind, w.id)
		if !ok || it.Version != w.version {
			t.Errorf("%s/%s = %+v (found %v), want version %s", w.kind, w.id, it, ok, w.version)
		}
	}
	if n := len(kinds(items, kindMicrocode)); n != 1 {
		t.Errorf("microcode items = %d, want one per distinct signature", n)
	}
	if _, ok := itemOf(items, kindInfraDB, "mongodb"); ok {
		t.Error("mongodb reported although mongod is not installed")
	}
}

func TestMySQLVersionTellsMariaDBApart(t *testing.T) {
	if e, v := parseMySQLVersion([]byte("/usr/sbin/mysqld  Ver 8.0.36-0ubuntu0.22.04.1 for Linux on x86_64 ((Ubuntu))")); e != "mysql" || v != "8.0.36" {
		t.Fatalf("mysql = %s %s", e, v)
	}
	if e, v := parseMySQLVersion([]byte("/usr/sbin/mysqld  Ver 10.6.16-MariaDB-0ubuntu0.22.04.1 for debian-linux-gnu")); e != "mariadb" || v != "10.6.16" {
		t.Fatalf("mariadb via mysqld symlink = %s %s", e, v)
	}
	if e, _ := parseMySQLVersion([]byte("garbage")); e != "" {
		t.Fatal("garbage parsed")
	}
}

func TestWindowsMicrocodeAndIISHelpers(t *testing.T) {
	if s := windowsCPUSignature("Intel64 Family 6 Model 140 Stepping 1", "GenuineIntel"); s != "GenuineIntel-6-140-1" {
		t.Fatalf("signature = %q", s)
	}
	// Intel: revision in the high dword.
	if r := windowsUpdateRevision([]byte{0, 0, 0, 0, 0xb6, 0, 0, 0}); r != "0xb6" {
		t.Fatalf("intel revision = %q", r)
	}
	// AMD: revision in the low dword.
	if r := windowsUpdateRevision([]byte{0x15, 0x12, 0x01, 0x0a, 0, 0, 0, 0}); r != "0xa011215" {
		t.Fatalf("amd revision = %q", r)
	}
	if windowsUpdateRevision([]byte{1, 2}) != "" || iisVersion(0, 0) != "" || iisVersion(10, 0) != "10.0" {
		t.Fatal("helpers")
	}
	if normaliseRevision("B6") != "0xb6" || normaliseRevision("0x0000B6") != "0xb6" {
		t.Fatal("normalise")
	}
}
