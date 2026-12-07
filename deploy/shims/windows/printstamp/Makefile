# Cross-build with mingw-w64 (x86_64-w64-mingw32-gcc). The production build is
# signed with the same EV Authenticode certificate as the agent MSI.
CC = x86_64-w64-mingw32-gcc
CFLAGS ?= -O2 -Wall -Wextra -Werror -DUNICODE -D_UNICODE
LDLIBS = -lwinspool -lgdi32

dssone_printstamp.dll: processor.c stamp.c ack.c dssone_printstamp.def dssone_printstamp.h
	$(CC) $(CFLAGS) -shared -o $@ processor.c stamp.c ack.c dssone_printstamp.def $(LDLIBS) -static-libgcc

clean:
	rm -f dssone_printstamp.dll
