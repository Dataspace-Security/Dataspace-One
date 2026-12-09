/*
 * NOT FUNCTIONAL -- the driver and extension that use this header are source
 * that has never been compiled with the WDK or Xcode, signed or loaded.
 *
 * dssone_verdict.h -- C mirror of the verdict wire protocol implemented in
 * internal/agent/verdict/protocol.go. Compiled only by the host-C test of
 * ../windows/minifilter/dsvr_frame.c (deploy/shims/shims_test.go).
 *
 * internal/agent/verdict/header_test.go parses the #define lines below and
 * fails when they drift from protocol.go. Edit both together.
 *
 * All integers are little-endian. Frames are request/response pairs: the
 * body of a filter communication port message on Windows
 * (../windows/minifilter/dssone_port.h), a stream on the macOS Unix socket.
 *
 * Request  = fixed header (DSVR_REQUEST_HEADER_BYTES), then nstrings strings,
 *            each a uint32 byte length followed by that many bytes (no NUL).
 *   offset  size  field
 *        0     4  magic      (DSVR_MAGIC)
 *        4     2  version    (DSVR_VERSION)
 *        6     2  reserved   (must be zero)
 *        8     8  id         (chosen by the shim, echoed back)
 *       16     4  pid
 *       20     4  reserved   (must be zero)
 *       24     8  size       (int64)
 *       32     2  nstrings
 *       34     2  reserved   (must be zero)
 *   Total: 36 bytes (matches requestHeaderBytes in protocol.go).
 *
 * Response = magic u32, version u16, decision u8, reason u8, id u64
 *            (DSVR_RESPONSE_BYTES).
 *
 * Strings appear in the order given by the DSVR_STR_* indexes below. The list
 * is append-only; a shim may send fewer strings than the service knows.
 *
 * RULES A SHIM MUST FOLLOW (ADR-0004; docs/ENFORCEMENT_SHIMS.md):
 *   1. Hard timeout: DSVR_SHIM_TIMEOUT_MS (5000 ms). On expiry, ALLOW.
 *   2. ALLOW on any parse error, absent service, or version mismatch.
 *   3. Never block in the kernel on user mode without a timeout.
 *   4. The shim parses nothing, matches nothing, evaluates no policy.
 *   5. A deny is applied only when the response carries DSVR_DECISION_DENY
 *      with a valid magic, version and echoed id. Unknown reason codes are
 *      logging-only; the decision byte alone is applied.
 */
#ifndef DSSONE_VERDICT_H
#define DSSONE_VERDICT_H

#include "dssone_stdint.h"

#define DSVR_MAGIC 0x44535652u
#define DSVR_VERSION 1
#define DSVR_MAX_FRAME_BYTES 131072
#define DSVR_REQUEST_HEADER_BYTES 36
#define DSVR_RESPONSE_BYTES 16
#define DSVR_SHIM_TIMEOUT_MS 5000

#define DSVR_DECISION_ALLOW 0
#define DSVR_DECISION_DENY 1

#define DSVR_REASON_POLICY_ALLOW 0
#define DSVR_REASON_POLICY_DENY 1
#define DSVR_REASON_TIMEOUT 2
#define DSVR_REASON_UNAVAILABLE 3
#define DSVR_REASON_SUPPRESSED 4
#define DSVR_REASON_FAIL_CLOSED 5

#define DSVR_STR_SID 0
#define DSVR_STR_CHANNEL 1
#define DSVR_STR_OPERATION 2
#define DSVR_STR_USER 3
#define DSVR_STR_PROCESS 4
#define DSVR_STR_PATH 5
#define DSVR_STR_DEST_KIND 6
#define DSVR_STR_DEST_VOLUME 7
#define DSVR_STR_DEST_SERIAL 8

#pragma pack(push, 1)
typedef struct dsvr_request_header {
    uint32_t magic;
    uint16_t version;
    uint16_t reserved0;
    uint64_t id;
    uint32_t pid;
    uint32_t reserved1;
    int64_t  size;
    uint16_t nstrings;
    uint16_t reserved2;
} dsvr_request_header;

typedef struct dsvr_response {
    uint32_t magic;
    uint16_t version;
    uint8_t  decision;
    uint8_t  reason;
    uint64_t id;
} dsvr_response;
#pragma pack(pop)

#endif /* DSSONE_VERDICT_H */
