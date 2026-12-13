CC      = gcc
CFLAGS  = -std=gnu11 -Wall -Wextra -O2 -Iinclude -D_POSIX_C_SOURCE=200112L
LDFLAGS = -lpthread
TARGET  = phantom-httpd
SRCS    = src/main.c src/server.c src/http_parser.c src/router.c \
          src/response.c src/mime.c src/logger.c src/pathsafe.c

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

test: $(TARGET) tests/test_pathsafe tests/test_parser
	./tests/test_pathsafe
	./tests/test_parser
	./tests/test_http.sh ./$(TARGET)
	timeout 300 ./tests/test_limits.sh ./$(TARGET)   # a hung server fails instead of stalling CI
	timeout 120 ./tests/test_conns.sh ./$(TARGET)

tests/test_pathsafe: tests/test_pathsafe.c src/pathsafe.c
	$(CC) $(CFLAGS) -o $@ $^

tests/test_parser: tests/test_parser.c src/http_parser.c
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(TARGET) tests/test_pathsafe tests/test_parser

.PHONY: clean test
