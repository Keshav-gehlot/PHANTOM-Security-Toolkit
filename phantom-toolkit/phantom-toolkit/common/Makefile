CC      = gcc
CFLAGS  = -std=gnu99 -Wall -Wextra -O2

.PHONY: test clean

test: tests/test_scope
	./tests/test_scope

tests/test_scope: tests/test_scope.c scope.c scope.h
	$(CC) $(CFLAGS) -o $@ tests/test_scope.c scope.c

clean:
	rm -f tests/test_scope tests/test_scope.exe
