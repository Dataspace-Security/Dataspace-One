#!/usr/bin/env bash
#
# Create the certificate pair the agent mTLS listener presents: the
# "how to get one" that README.md §6 and docker-compose.yml point at.
#
#   agent-certs.sh self-signed <host>   # a pilot fleet: self-signed for now
#   agent-certs.sh csr <host>           # a real fleet: a CSR to hand to your CA
#
# <host> is the name endpoints reach the listener on -- the same name
# DLP_AGENT_URL will carry (e.g. agents.dlp.example.com, or a public IP). It
# goes into the certificate's subjectAltName: the agent verifies the listener
# by that name (docs/AGENT_PROTOCOL.md §1), so a SAN that does not match the
# name the endpoints are told to reach is the one failure mode an enrolment
# that says "certificate invalid" means.
#
# Where the pair lands:
#   ./secrets/agent_cert.pem, ./secrets/agent_key.pem
# which are the paths docker-compose.yml's `agent_cert`/`agent_key` secrets
# already declare (secrets: file: ./secrets/agent_cert.pem ...), so after
# this the remaining steps are README §6's: uncomment the four -agent-* lines
# on the server, add the two names to its secrets list, publish 8443, and set
# DLP_AGENT_URL in .env.
#
# Self-signed mode is for a pilot, not the stand-up: endpoints verify the
# listener's certificate the way they verify any TLS server, and a
# self-signed chain verifies against nothing a workstation already trusts. In
# a fleet that is not allowed to run -insecure (release builds refuse the
# flag, see cmd/dssone-agent), the certificate must come from a CA the
# endpoints trust -- the organisation's internal CA, deployed through the same
# GPO that ships the agent, or a public CA if the listener is on a public
# name. The csr mode is that path: hand the CSR to the CA and save the pair
# it returns into the same two files. Re-running either mode replaces the
# certificate; the agents hold nothing of it pinned, so nothing on a device
# needs to change.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

usage() {
  echo "usage: $0 self-signed <host> | csr <host>" >&2
  exit 2
}

mode="${1:-}"; host="${2:-}"
if [ -z "$host" ] || [ "$host" = "-h" ] || [ "$host" = "--help" ]; then
  usage
fi

# A SAN names a hostname as DNS: and an address as IP:; the listener's name
# is whichever the operator passes, and it must be written down in the
# form a verifier will look for it.
san="DNS:$host"
if [[ "$host" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  san="IP:$host"
fi

key=./secrets/agent_key.pem
cert=./secrets/agent_cert.pem
mkdir -p ./secrets

case "$mode" in
  self-signed)
    echo "==> writing a self-signed server certificate for $san to $cert" >&2
    openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
      -keyout "$key" -out "$cert" \
      -subj "/CN=$host" \
      -addext "subjectAltName=$san" \
      -addext "extendedKeyUsage=serverAuth" \
      2>/dev/null
    chmod 600 "$key"
    echo "==> done." >&2
    echo "    This is a pilot certificate: endpoints that are not allowed -insecure" >&2
    echo "    will not trust it. For the stand-up, run '$0 csr $host' instead and have" >&2
    echo "    the CA that the fleet already trusts issue the pair." >&2
    ;;
  csr)
    # The key stays in this deployment for the life of the listener; only the
    # certificate is re-issued. A key that exists is reused and only the CSR
    # is rebuilt, so re-running against a new CA does not orphan the
    # certificate an operator already filed somewhere.
    if [ ! -s "$key" ]; then
      echo "==> generating $key (kept for the life of the listener)" >&2
      openssl genpkey -algorithm rsa -pkeyopt rsa_keygen_bits:2048 -out "$key" 2>/dev/null
      chmod 600 "$key"
    fi
    echo "==> writing a certificate signing request for $san to ./secrets/agent.csr" >&2
    # Note: many CAs copy SANs from the CSR, but not all -- the ones that do
    # not take the SAN from the CSR need it requested on the order form.
    # A CSR that names the wrong thing fails at handshake, not at issue,
    # so read it back before sending.
    openssl req -new -key "$key" -out ./secrets/agent.csr \
      -subj "/CN=$host" -addext "subjectAltName=$san" 2>/dev/null
    echo "==> CSR written. Check its subjectAltName, hand it to the CA, and when" >&2
    echo "    the certificate comes back save it as $cert (the key is in place)." >&2
    ;;
  *)
    usage
    ;;
esac
