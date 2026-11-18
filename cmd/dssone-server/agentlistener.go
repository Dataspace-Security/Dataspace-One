package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/url"

	"github.com/dataspace-security/dssone/internal/enrolcode"
)

// The agent listener's certificate and key.
//
// On a host with a filesystem they are two PEM files (-agent-cert, -agent-key).
// On Temps there is neither a mount nor a flag to carry a secret, so they can
// instead arrive as PEM text in the environment (DLP_AGENT_CERT_PEM and
// DLP_AGENT_KEY_PEM), next to the database URL and the CA key encryption key
// that already travel that way. The text wins when both are given, so an
// environment that sets it never silently serves a stale file.
//
// Not flags: a private key on a command line shows up in process listings and
// in the image's CMD.
func agentCertificate(cfg config) (tls.Certificate, error) {
	switch {
	case cfg.agentCertPEM != "" || cfg.agentKeyPEM != "":
		if cfg.agentCertPEM == "" || cfg.agentKeyPEM == "" {
			return tls.Certificate{}, errors.New(
				"agent listener: DLP_AGENT_CERT_PEM and DLP_AGENT_KEY_PEM must both be set")
		}
		cert, err := tls.X509KeyPair([]byte(cfg.agentCertPEM), []byte(cfg.agentKeyPEM))
		if err != nil {
			return tls.Certificate{}, fmt.Errorf(
				"agent listener: DLP_AGENT_CERT_PEM and DLP_AGENT_KEY_PEM do not form a key pair "+
					"(is the key for this certificate, and is it unencrypted PEM?): %w", err)
		}
		return cert, nil
	case cfg.agentCert != "" && cfg.agentKey != "":
		cert, err := tls.LoadX509KeyPair(cfg.agentCert, cfg.agentKey)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("agent listener: load certificate: %w", err)
		}
		return cert, nil
	default:
		return tls.Certificate{}, errors.New(
			"-agent-addr requires a certificate: -agent-cert and -agent-key, " +
				"or DLP_AGENT_CERT_PEM and DLP_AGENT_KEY_PEM")
	}
}

// checkAgentURL refuses an address no machine could use, before any token
// carries it to a fleet: not an https origin, a path, a placeholder.
func checkAgentURL(raw string) error {
	if raw == "" {
		return nil
	}
	if _, err := enrolcode.Encode(raw, enrolcode.TokenPrefix+"x"); err != nil {
		return fmt.Errorf("-agent-url %q: %w", raw, err)
	}
	if u, err := url.Parse(raw); err != nil || u.Scheme != "https" {
		return fmt.Errorf("-agent-url %q must be https://host[:port]: agents verify the listener with TLS", raw)
	}
	return nil
}

// agentCertCovers reports whether the certificate is valid for the host in the
// address endpoints are told to reach. Agents verify the listener by that name,
// so a certificate for a different one is an enrolment that fails on every
// machine with "certificate invalid", which is a hard thing to trace from a
// fleet back to a setting.
func agentCertCovers(cert tls.Certificate, agentURL string) error {
	if agentURL == "" || len(cert.Certificate) == 0 {
		return nil
	}
	u, err := url.Parse(agentURL)
	if err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("parse listener certificate: %w", err)
	}
	if err := leaf.VerifyHostname(u.Hostname()); err != nil {
		return fmt.Errorf("the listener certificate does not cover %q, the name endpoints are told to reach: %w",
			u.Hostname(), err)
	}
	return nil
}

// warnAgentSettings says, once at start, what the combination of settings means
// for the console. None is fatal: a wrong agent setting must not take the
// console down for everyone on the deployment, but each leaves enrolment
// broken in a way that is silent until someone tries it.
func warnAgentSettings(cfg config, log *slog.Logger) {
	r, _ := parseRole(cfg.role)
	switch {
	case cfg.agentAddr != "" && cfg.agentURL == "":
		log.Warn("the agent listener is on but -agent-url is not set; the console will show no install "+
			"commands or enrolment code until it is", "agent_addr", cfg.agentAddr)
	case cfg.agentAddr == "" && cfg.agentURL != "" && r.RunsIngest():
		// An api-role console legitimately has a URL and no listener: its
		// ingest tier runs elsewhere (deploy/ingest-host). A process that is
		// meant to serve devices and has no listener is the mistake.
		log.Warn("-agent-url is set and this process runs ingest, but the agent listener is off "+
			"(no -agent-addr); devices cannot enrol here unless an ingest-role server serves that address",
			"agent_url", cfg.agentURL, "role", cfg.role)
	}
}
