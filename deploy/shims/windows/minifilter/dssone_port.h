/*
 * dssone_port.h -- the filter communication port between dssonefilter.sys
 * and the agent.
 *
 * SOURCE WRITTEN, NEVER BUILT, NEVER SIGNED, NEVER LOADED.
 *
 * Mirrors the constants in internal/agent/verdict/fltport.go;
 * internal/agent/verdict/fltport_header_test.go parses the #define lines
 * below and fails when the two drift. Edit both together.
 *
 * Direction: the driver owns the port (FltCreateCommunicationPort) and the
 * agent connects (FilterConnectCommunicationPort). Verdict requests go
 * driver -> agent with FltSendMessage; the message body is one DSVR request
 * frame (../../include/dssone_verdict.h) and the reply body one DSVR
 * response. Control messages go agent -> driver with FilterSendMessage and
 * use the DSMF layout below.
 */
#ifndef DSSONE_PORT_H
#define DSSONE_PORT_H

#define DSSONE_PORT_NAME L"\\DssOneVerdictPort"
#define DSSONE_DRIVER_NAME L"dssonefilter"

/* One agent connection at a time. A second connection attempt -- a second
 * agent, or anything else that got past the port's administrators-only
 * security descriptor -- is refused while the first is live. */
#define DSSONE_PORT_MAX_CONNECTIONS 1

/* sizeof(FILTER_MESSAGE_HEADER) and sizeof(FILTER_REPLY_HEADER) as user mode
 * sees them. Stated here only so the Go side's assumption is written down
 * next to the driver; the driver itself never adds or strips them. */
#define DSSONE_FILTER_MESSAGE_HEADER_BYTES 16
#define DSSONE_FILTER_REPLY_HEADER_BYTES 16

/* Control messages (agent -> driver). */
#define DSMF_MAGIC 0x44534D46u
#define DSMF_VERSION 1
#define DSMF_CMD_STATS 1
#define DSMF_REQUEST_BYTES 8
#define DSMF_STATS_BYTES 56

#include "dssone_stdint.h"

#pragma pack(push, 1)
typedef struct dsmf_request {
    uint32_t magic;    /* DSMF_MAGIC */
    uint16_t version;  /* DSMF_VERSION */
    uint16_t command;  /* DSMF_CMD_* */
} dsmf_request;

/* Every field but asked and denied is a fail-open the agent never saw. */
typedef struct dsmf_stats {
    uint32_t magic;    /* DSMF_MAGIC */
    uint16_t version;  /* DSMF_VERSION */
    uint16_t reserved; /* zero */
    uint64_t asked;    /* requests sent to the agent */
    uint64_t denied;   /* BLOCK answers applied */
    uint64_t timeouts; /* FltSendMessage returned STATUS_TIMEOUT; allowed */
    uint64_t errors;   /* any other send failure, or a reply that did not validate; allowed */
    uint64_t no_client;/* no agent connected; allowed without asking */
    uint64_t skipped;  /* wrong IRQL, no name, frame too large; allowed without asking */
} dsmf_stats;
#pragma pack(pop)

#endif /* DSSONE_PORT_H */
