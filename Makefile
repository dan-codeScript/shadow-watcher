CC = gcc
CFLAGS = -Wall -Wextra -Iinclude
LDFLAGS = -lcap

SRC = src/main.c src/capabilities.c src/scanner.c
OBJ = $(SRC:.c=.o)
TARGET = bin/shadow-watcher

all: $(TARGET)

$(TARGET): $(OBJ)
	@mkdir -p bin
	$(CC) $(OBJ) -o $(TARGET) $(LDFLAGS)

clean:
	rm -f src/*.o $(TARGET)