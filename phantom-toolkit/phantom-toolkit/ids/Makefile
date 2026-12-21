CC      = gcc
CFLAGS  = -std=gnu99 -Wall -Wextra -O2 -Iinclude
TARGET  = phantom-ids
SRCS    = src/main.c src/capture.c src/rules.c src/alert.c

ifeq ($(OS),Windows_NT)
EXE        = .exe
TEST_FLAGS = -Itests/shim
else
EXE        =
TEST_FLAGS =
endif
TEST_RULES = tests/test_rules$(EXE)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) -o $@ $^

$(TEST_RULES): tests/test_rules.c src/rules.c include/ids.h
	$(CC) -std=gnu99 -Wall -Wextra -O2 $(TEST_FLAGS) -Iinclude -o $@ tests/test_rules.c src/rules.c

test: $(TEST_RULES)
	./$(TEST_RULES)

clean:
	rm -f $(TARGET) tests/test_rules tests/test_rules.exe

.PHONY: clean test
