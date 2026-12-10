package protocol

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Post-update health checks (the patch ticket's HealthChecks). Each is a
// fixed probe the agent knows how to run; none runs a command the ticket
// names. The first two predate PRD 13; the rest were added for servers:
//
//	service_running  Name is a service (Windows service, systemd unit,
//	                 launchd label) that must be running.
//	tcp_listening    Name is a port something must listen on locally.
//	process_running  Name is a process (executable file name, without a
//	                 path) that must be running.
//	http_ok          Name is an http(s) URL on this machine (localhost,
//	                 127.0.0.1 or [::1]) that must answer 2xx or 3xx within
//	                 ten seconds. Redirects are not followed.
//	db_connect       Name is postgres://host:port, mysql://host:port or
//	                 redis://host:port; the agent connects and checks the
//	                 server answers in its own protocol (the Postgres
//	                 SSLRequest reply, the MySQL greeting, Redis PONG). No
//	                 credentials are sent, so it shows the database is up and
//	                 reachable, not that a login works.
const (
	HealthServiceRunning = "service_running"
	HealthTCPListening   = "tcp_listening"
	HealthProcessRunning = "process_running"
	HealthHTTPOK         = "http_ok"
	HealthDBConnect      = "db_connect"
)

var (
	healthServiceRe = regexp.MustCompile(`^[A-Za-z0-9_.$ -]{1,80}$`)
	healthProcessRe = regexp.MustCompile(`^[A-Za-z0-9_.+ -]{1,100}$`)
)

// HealthDBKinds are the databases db_connect can probe.
var HealthDBKinds = map[string]bool{"postgres": true, "mysql": true, "redis": true}

// ValidateHealthCheck checks one health check; the server refuses a bad one
// when a deployment is created and the agent refuses it again before
// probing.
func ValidateHealthCheck(c HealthCheck) error {
	switch c.Type {
	case HealthServiceRunning:
		if !healthServiceRe.MatchString(c.Name) {
			return fmt.Errorf("invalid service name")
		}
	case HealthTCPListening:
		if p, err := strconv.Atoi(c.Name); err != nil || p < 1 || p > 65535 {
			return fmt.Errorf("name must be a port number")
		}
	case HealthProcessRunning:
		if !healthProcessRe.MatchString(c.Name) {
			return fmt.Errorf("a process is its file name, like nginx or sqlservr.exe")
		}
	case HealthHTTPOK:
		u, err := url.Parse(c.Name)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || len(c.Name) > 300 {
			return fmt.Errorf("an http_ok check is an http or https URL without credentials")
		}
		switch strings.ToLower(u.Hostname()) {
		case "localhost", "127.0.0.1", "::1":
		default:
			return fmt.Errorf("an http_ok check probes this machine: use localhost, 127.0.0.1 or [::1]")
		}
	case HealthDBConnect:
		_, _, err := ParseDBTarget(c.Name)
		return err
	default:
		return fmt.Errorf("type must be service_running, tcp_listening, process_running, http_ok or db_connect")
	}
	return nil
}

// ParseDBTarget splits a db_connect name into the database kind and a
// host:port address.
func ParseDBTarget(name string) (kind, addr string, err error) {
	u, perr := url.Parse(name)
	if perr != nil || !HealthDBKinds[u.Scheme] || u.User != nil || u.Host == "" || (u.Path != "" && u.Path != "/") || len(name) > 300 {
		return "", "", fmt.Errorf("a db_connect check is postgres://host:port, mysql://host:port or redis://host:port, without credentials")
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"postgres": "5432", "mysql": "3306", "redis": "6379"}[u.Scheme]
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return "", "", fmt.Errorf("the db_connect port is not a port number")
	}
	return u.Scheme, net.JoinHostPort(u.Hostname(), port), nil
}
