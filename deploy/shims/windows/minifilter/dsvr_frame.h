/*
 * dsvr_frame.h -- build DSVR request frames and judge DSVR responses.
 *
 * SOURCE WRITTEN, NEVER BUILT WITH THE WDK, NEVER SIGNED, NEVER LOADED.
 * This file and dsvr_frame.c are the one part of the driver that is compiled
 * and run on this project's CI host: they are plain C99 with no WDK or libc
 * dependency, and deploy/shims/shims_test.go builds them with the host C
 * compiler, runs test/frame_harness.c, and compares the frame byte for byte
 * with the one Go's verdict.EncodeRequest writes (deploy/shims/testdata).
 *
 * Wire format: ../../include/dssone_verdict.h, which mirrors
 * internal/agent/verdict/protocol.go.
 *
 * Kernel rules this file keeps so it can run at any IRQL:
 *   - no allocation, no locks, no calls outside this file;
 *   - every write is bounds-checked against the caller's capacity;
 *   - every failure is reported, and the caller's failure path is ALLOW.
 */
#ifndef DSVR_FRAME_H
#define DSVR_FRAME_H

#include <stddef.h>
#include "dssone_verdict.h"

/* One request string: UTF-8 bytes, not NUL-terminated. data may be NULL only
 * when len is 0. */
typedef struct dsvr_str {
    const char *data;
    uint32_t    len;
} dsvr_str;

/* Exact size of a request frame carrying these strings, or 0 when it would
 * exceed DSVR_MAX_FRAME_BYTES (in which case the caller allows without
 * asking). */
size_t dsvr_frame_size(const dsvr_str *strs, uint16_t count);

/* Writes one request frame into buf. Returns the number of bytes written, or
 * 0 when buf is too small, the frame is too large, or an argument is invalid.
 * Nothing is written past cap. */
size_t dsvr_frame_write(uint8_t *buf, size_t cap,
                        uint64_t id, uint32_t pid, int64_t size,
                        const dsvr_str *strs, uint16_t count);

/* Judges a reply. Returns DSVR_DECISION_DENY only when buf holds a complete
 * response with the right magic and version, echoing expect_id, whose
 * decision byte is DSVR_DECISION_DENY. Every other input -- short, wrong
 * magic, wrong version, wrong id, an unknown decision byte -- returns
 * DSVR_DECISION_ALLOW. reason_out, when not NULL, receives the reason byte of
 * a well-formed response (logging only; never applied) or
 * DSVR_REASON_UNAVAILABLE. */
uint8_t dsvr_response_decision(const uint8_t *buf, size_t len,
                               uint64_t expect_id, uint8_t *reason_out);

#endif /* DSVR_FRAME_H */
