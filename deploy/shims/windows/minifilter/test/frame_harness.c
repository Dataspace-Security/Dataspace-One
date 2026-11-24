/*
 * frame_harness.c -- host-compiled test of dsvr_frame.c.
 *
 * Built and run by deploy/shims/shims_test.go with the host C compiler (it is
 * skipped when there is none). Prints the golden request frame as hex on
 * stdout so the Go test can compare it with deploy/shims/testdata/request.hex,
 * which Go's verdict.EncodeRequest produced. argv[1] is the golden DENY
 * response (testdata/response_deny.hex). Exits non-zero on any failed check.
 *
 * This is user-mode test code. It is not part of the driver.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dsvr_frame.h"

static int failures;

#define CHECK(cond, what)                                   \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "FAIL: %s\n", (what));          \
            failures++;                                     \
        }                                                   \
    } while (0)

static int nibble(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static size_t unhex(const char *s, uint8_t *out, size_t cap)
{
    size_t n = 0;
    while (s[0] != '\0' && s[1] != '\0' && n < cap) {
        int hi = nibble(s[0]), lo = nibble(s[1]);
        if (hi < 0 || lo < 0) break;
        out[n++] = (uint8_t)((hi << 4) | lo);
        s += 2;
    }
    return n;
}

/* The golden request. Keep in step with goldenRequest in shims_test.go. */
static const char *const golden[] = {
    "S-1-5-21-1-2-3-1001",                 /* DSVR_STR_SID */
    "usb",                                 /* DSVR_STR_CHANNEL */
    "write",                               /* DSVR_STR_OPERATION */
    "",                                    /* DSVR_STR_USER */
    "C:\\Windows\\explorer.exe",           /* DSVR_STR_PROCESS */
    "E:\\payroll \xe2\x82\xb9 Q3.xlsx",    /* DSVR_STR_PATH (U+20B9 RUPEE SIGN) */
    "removable",                           /* DSVR_STR_DEST_KIND */
    "E:",                                  /* DSVR_STR_DEST_VOLUME */
    "0401abcd",                            /* DSVR_STR_DEST_SERIAL */
};

#define GOLDEN_ID   0x0102030405060708ull
#define GOLDEN_PID  4242u
#define GOLDEN_SIZE 123456789

static uint8_t frame[DSVR_MAX_FRAME_BYTES];

int main(int argc, char **argv)
{
    dsvr_str strs[9];
    uint8_t resp[64], bad[64];
    uint8_t reason = 0xff;
    size_t n, rn, i;
    char *huge;

    for (i = 0; i < 9; i++) {
        strs[i].data = golden[i];
        strs[i].len = (uint32_t)strlen(golden[i]);
    }

    n = dsvr_frame_write(frame, sizeof frame, GOLDEN_ID, GOLDEN_PID, GOLDEN_SIZE, strs, 9);
    CHECK(n > 0, "golden frame written");
    CHECK(n == dsvr_frame_size(strs, 9), "frame size matches what was written");
    CHECK(dsvr_frame_write(frame, n - 1, GOLDEN_ID, GOLDEN_PID, GOLDEN_SIZE, strs, 9) == 0,
          "a buffer one byte short is refused");
    CHECK(dsvr_frame_write(NULL, n, GOLDEN_ID, GOLDEN_PID, GOLDEN_SIZE, strs, 9) == 0,
          "a NULL buffer is refused");

    /* A frame over the limit is refused rather than truncated. */
    huge = (char *)malloc(DSVR_MAX_FRAME_BYTES);
    if (huge != NULL) {
        dsvr_str big[1];
        memset(huge, 'a', DSVR_MAX_FRAME_BYTES);
        big[0].data = huge;
        big[0].len = DSVR_MAX_FRAME_BYTES - DSVR_REQUEST_HEADER_BYTES - 4;
        CHECK(dsvr_frame_size(big, 1) == DSVR_MAX_FRAME_BYTES, "a frame of exactly the limit fits");
        big[0].len++;
        CHECK(dsvr_frame_size(big, 1) == 0, "a frame one byte over the limit is refused");
        big[0].len = 0xffffffffu;
        CHECK(dsvr_frame_size(big, 1) == 0, "a 4 GiB string does not overflow the size");
        free(huge);
    }
    {
        dsvr_str nul[1];
        nul[0].data = NULL;
        nul[0].len = 3;
        CHECK(dsvr_frame_size(nul, 1) == 0, "a NULL string with a length is refused");
        nul[0].len = 0;
        CHECK(dsvr_frame_size(nul, 1) == DSVR_REQUEST_HEADER_BYTES + 4, "a NULL empty string is fine");
    }

    /* Responses. */
    if (argc < 2) {
        fprintf(stderr, "usage: frame_harness <deny-response-hex>\n");
        return 2;
    }
    rn = unhex(argv[1], resp, sizeof resp);
    CHECK(rn == DSVR_RESPONSE_BYTES, "golden response is DSVR_RESPONSE_BYTES long");

    CHECK(dsvr_response_decision(resp, rn, GOLDEN_ID, &reason) == DSVR_DECISION_DENY, "golden deny is applied");
    CHECK(reason == DSVR_REASON_POLICY_DENY, "golden reason is reported");

    CHECK(dsvr_response_decision(resp, rn, GOLDEN_ID + 1, &reason) == DSVR_DECISION_ALLOW, "wrong id allows");
    CHECK(reason == DSVR_REASON_UNAVAILABLE, "wrong id reports unavailable");
    CHECK(dsvr_response_decision(resp, rn - 1, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "short reply allows");
    CHECK(dsvr_response_decision(NULL, rn, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "NULL reply allows");

    memcpy(bad, resp, rn);
    bad[0] ^= 0xff;
    CHECK(dsvr_response_decision(bad, rn, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "bad magic allows");
    memcpy(bad, resp, rn);
    bad[4] = 2;
    CHECK(dsvr_response_decision(bad, rn, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "bad version allows");
    memcpy(bad, resp, rn);
    bad[6] = 7;
    CHECK(dsvr_response_decision(bad, rn, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "unknown decision allows");
    memcpy(bad, resp, rn);
    bad[6] = DSVR_DECISION_ALLOW;
    CHECK(dsvr_response_decision(bad, rn, GOLDEN_ID, NULL) == DSVR_DECISION_ALLOW, "allow allows");
    memcpy(bad, resp, rn);
    bad[7] = 200;
    CHECK(dsvr_response_decision(bad, rn, GOLDEN_ID, NULL) == DSVR_DECISION_DENY,
          "an unknown reason does not stop a deny (reasons are logging only)");

    for (i = 0; i < n; i++) {
        printf("%02x", frame[i]);
    }
    printf("\n");
    return failures ? 1 : 0;
}
