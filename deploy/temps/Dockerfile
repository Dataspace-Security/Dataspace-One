# The control plane image for the Temps-hosted multi-tenant service.
#
# Same packaging idea as deploy/Dockerfile: it packages release binaries built
# outside this file (CGO off, -trimpath) on scratch. The differences come
# from Temps running a container from an image and nothing else:
#
#   - The console is baked in at /console. Temps has no bind mounts, so the
#     compose file's read-only mount of web/console/dist is not available.
#   - The marketing website (web/site) is baked in at /site and served at the
#     root, with the console under -console-path (/app).
#   - The agent binaries are baked in at /agent, so the console can offer a
#     one-line install that downloads from its own origin.
#   - Both architectures are in one context (dssone-server-linux-amd64 and
#     -arm64), picked by TARGETARCH, so one multi-arch tag serves the amd64
#     nodes and the arm64 one.
#
# Temps cannot pass command-line flags either, so the workflow appends a CMD
# line with this deployment's flags (base URL, SMTP host and From address)
# when it stages the build context. See .github/workflows/deploy-temps.yml.

FROM scratch

ARG TARGETARCH

COPY ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# On scratch there is no tzdata; see deploy/Dockerfile for why this matters.
COPY zoneinfo.tar.gz /usr/share/zoneinfo.tar.gz
ENV ZONEINFO=/usr/share/zoneinfo.tar.gz

COPY dssone-server-linux-${TARGETARCH} /dssone-server
COPY console /console
COPY site /site
# The agent binaries and their SHA256SUMS, served by the console origin as the
# one-line installer (-agent-dist-dir).
COPY agent /agent
# The deploy script and the agent listener's compose file this image was built
# with. Nothing in the image runs them: the control plane keeps hand-installed
# copies (deploy.sh is the deploy key's forced command), and deploy.sh compares
# those with these to say when they have fallen behind the repository.
COPY deploy /deploy

USER 65532:65532

EXPOSE 8080

ENTRYPOINT ["/dssone-server"]
