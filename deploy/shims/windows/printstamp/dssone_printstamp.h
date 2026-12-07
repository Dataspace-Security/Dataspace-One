/*
 * dssone_printstamp.h -- pipe name and ACK shape for the print stamp plugin.
 *
 * Compiled with mingw-w64 (Makefile); not yet loaded by a spooler or signed.
 *
 * Mirrored in internal/agent/printstamp/protocol.go. Edit both together;
 * printstamp/header_test.go parses the #define lines below.
 */
#ifndef DSSONE_PRINTSTAMP_H
#define DSSONE_PRINTSTAMP_H

#define DSSONE_PRINTSTAMP_PIPE L"\\\\.\\pipe\\dataspace-dlp-printstamp"
#define DSSONE_PRINTSTAMP_ACK_VERSION 1

/* Max UTF-8 bytes for one ACK JSON line. */
#define DSSONE_PRINTSTAMP_ACK_MAX 4096

#endif /* DSSONE_PRINTSTAMP_H */
