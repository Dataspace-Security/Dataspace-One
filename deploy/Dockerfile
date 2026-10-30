# The control plane image.
#
# # Why the binary is built outside this file
#
# scripts/build-release.sh already produces a deterministic binary -- CGO off,
# -trimpath, a pinned toolchain, and a reproducibility check that builds twice
# from two different directories and compares bytes. Rebuilding inside a
# Dockerfile would produce a second, differently-made binary that the published
# checksums do not cover, and the customer who wants to verify what they are
# running would have nothing to compare against.
#
# So this image *packages* the release artefact. The build context is expected to
# contain a linux binary at the path given by BINARY, which is what
# scripts/airgap-bundle.sh arranges.
#
# # Why scratch
#
# The binary is static. A base image would add a package manager, a shell, and a
# CVE feed to track, all in aid of a container whose entire job is to exec one
# static file. For an air-gapped bank the smaller consideration is size and the
# larger one is that every layer here is a thing their scanner will ask about and
# their change board will want a patch cadence for.
#
# The cost is real and worth stating: there is no shell, so `docker exec` into a
# running container gets you nothing. Diagnostics are the log, the metrics
# listener, and `-verify`. That is a deliberate trade, not an oversight.

FROM scratch

# Certificate authorities, for outbound TLS: the tenant's identity provider, a
# SIEM webhook, a customer's key manager. Copied from the build context rather
# than installed, so this image still builds with no network at all -- which is
# the whole point of the edition it is for.
COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Zone data. Working hours are a per-tenant setting in a named timezone, and on
# scratch there is no tzdata, so `Asia/Kolkata` would silently resolve to UTC and
# every event in a nine-hour window would be scored as out-of-hours.
COPY zoneinfo.tar.gz /usr/share/zoneinfo.tar.gz
ENV ZONEINFO=/usr/share/zoneinfo.tar.gz

ARG BINARY=dssone-server
COPY ${BINARY} /dssone-server

# Non-root by number, because there is no /etc/passwd to name a user in.
USER 65532:65532

# Documentation only; compose and the chart publish these deliberately. The
# metrics port carries no authentication and must never be exposed by default.
EXPOSE 8080 9100

ENTRYPOINT ["/dssone-server"]
