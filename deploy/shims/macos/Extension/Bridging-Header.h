/*
 * Bridging header for the DSS ONE Endpoint Security extension.
 * SOURCE WRITTEN, NEVER COMPILED.
 *
 * audit_token_to_pid / audit_token_to_euid live in libbsm, which has no Swift
 * module of its own. Linked with -lbsm (project.yml).
 */
#include <bsm/libbsm.h>
