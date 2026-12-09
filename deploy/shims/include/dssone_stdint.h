/*
 * Fixed-width integer types for the shim headers, in user mode and in the
 * kernel.
 *
 * In a kernel-mode driver (the WDK's /kernel switch defines _KERNEL_MODE)
 * there is no <stdint.h> in km\crt, so the compiler finds Visual C++'s
 * user-mode one, which pulls in vcruntime.h and collides with the kernel CRT
 * (km\crt\crtdefs.h): C4083 and C4005, errors under /WX. The kernel build
 * defines the types from the compiler's own sized integers instead; user-mode
 * builds (the frame tests, the agent's cgo-free Go mirror) keep <stdint.h>.
 */
#ifndef DSSONE_STDINT_H
#define DSSONE_STDINT_H

#if defined(_KERNEL_MODE)
typedef signed __int8 int8_t;
typedef unsigned __int8 uint8_t;
typedef signed __int16 int16_t;
typedef unsigned __int16 uint16_t;
typedef signed __int32 int32_t;
typedef unsigned __int32 uint32_t;
typedef signed __int64 int64_t;
typedef unsigned __int64 uint64_t;
#else
#include <stdint.h>
#endif

#endif /* DSSONE_STDINT_H */
