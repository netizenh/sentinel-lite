CC = gcc
CFLAGS = -Wall -Wextra -Iinclude -std=c11 -g
LDFLAGS = -lcrypto # for openssl later

SRCS  = src/main.c
SRCS += src/scanner.c
SRCS += src/utils.c
SRCS += src/permissions.c
SRCS += src/hashing.c

OBJS = $(SRCS:.c=.o)
TARGET = sentinel

all: $(TARGET)

$(TARGET): $(OBJS)
		$(CC) $(OBJS) -o $(TARGET) $(LDFLAGS)

%.o: %.c
		$(CC) $(CFLAGS) -c $< -o $@

clean:
		rm -f $(OBJS) $(TARGET)