CC      = gcc
CFLAGS  = -std=gnu99 -Wall -Wextra -O2 -Iinclude -D_POSIX_C_SOURCE=200112L
TARGET  = phantom-dns
SRCS    = src/main.c src/packet.c src/query.c src/cache.c \
          src/resolve.c src/cli.c

ifeq ($(OS),Windows_NT)
EXE       = .exe
TEST_LIBS = -lws2_32
else
EXE       =
TEST_LIBS =
endif
TEST_PACKET = tests/test_packet$(EXE)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

$(TEST_PACKET): tests/test_packet.c src/packet.c include/dns.h
	$(CC) -std=gnu99 -Wall -Wextra -O2 -Iinclude -o $@ tests/test_packet.c src/packet.c $(TEST_LIBS)

test: $(TEST_PACKET)
	./$(TEST_PACKET)

clean:
	rm -f $(TARGET) tests/test_packet tests/test_packet.exe

.PHONY: clean test
