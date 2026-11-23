/*
 * dsvr_frame.c -- see dsvr_frame.h.
 *
 * SOURCE WRITTEN, NEVER BUILT WITH THE WDK, NEVER SIGNED, NEVER LOADED.
 * Compiled with the host C compiler and tested against the Go encoder by
 * deploy/shims/shims_test.go; that is the only verification it has had.
 */
#include "dsvr_frame.h"

static void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

static void put64(uint8_t *p, uint64_t v)
{
    put32(p, (uint32_t)v);
    put32(p + 4, (uint32_t)(v >> 32));
}

static uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get64(const uint8_t *p)
{
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

size_t dsvr_frame_size(const dsvr_str *strs, uint16_t count)
{
    size_t total = DSVR_REQUEST_HEADER_BYTES;
    uint16_t i;

    if (count > 0 && strs == NULL) {
        return 0;
    }
    for (i = 0; i < count; i++) {
        if (strs[i].len > 0 && strs[i].data == NULL) {
            return 0;
        }
        /* Checked before adding, so neither size_t nor the frame budget can
         * overflow: each string is at most the remaining budget. */
        if (strs[i].len > DSVR_MAX_FRAME_BYTES ||
            total + 4u + (size_t)strs[i].len > DSVR_MAX_FRAME_BYTES) {
            return 0;
        }
        total += 4u + (size_t)strs[i].len;
    }
    return total;
}

size_t dsvr_frame_write(uint8_t *buf, size_t cap,
                        uint64_t id, uint32_t pid, int64_t size,
                        const dsvr_str *strs, uint16_t count)
{
    size_t need = dsvr_frame_size(strs, count);
    size_t off;
    uint16_t i;
    uint32_t j;

    if (buf == NULL || need == 0 || need > cap) {
        return 0;
    }

    put32(buf + 0, DSVR_MAGIC);
    put16(buf + 4, DSVR_VERSION);
    put16(buf + 6, 0);
    put64(buf + 8, id);
    put32(buf + 16, pid);
    put32(buf + 20, 0);
    put64(buf + 24, (uint64_t)size);
    put16(buf + 32, count);
    put16(buf + 34, 0);

    off = DSVR_REQUEST_HEADER_BYTES;
    for (i = 0; i < count; i++) {
        put32(buf + off, strs[i].len);
        off += 4;
        for (j = 0; j < strs[i].len; j++) {
            buf[off + j] = (uint8_t)strs[i].data[j];
        }
        off += strs[i].len;
    }
    return off;
}

uint8_t dsvr_response_decision(const uint8_t *buf, size_t len,
                               uint64_t expect_id, uint8_t *reason_out)
{
    if (reason_out != NULL) {
        *reason_out = DSVR_REASON_UNAVAILABLE;
    }
    if (buf == NULL || len < DSVR_RESPONSE_BYTES) {
        return DSVR_DECISION_ALLOW;
    }
    if (get32(buf + 0) != DSVR_MAGIC || get16(buf + 4) != DSVR_VERSION) {
        return DSVR_DECISION_ALLOW;
    }
    if (get64(buf + 8) != expect_id) {
        return DSVR_DECISION_ALLOW;
    }
    if (reason_out != NULL) {
        *reason_out = buf[7];
    }
    /* The decision byte alone is applied; anything but DENY is ALLOW. */
    return buf[6] == DSVR_DECISION_DENY ? DSVR_DECISION_DENY : DSVR_DECISION_ALLOW;
}
