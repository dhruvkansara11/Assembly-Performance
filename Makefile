CC=gcc
CFLAGS=-std=c11 -O2 -Wall -Wextra -pedantic

all: analyzer

analyzer: analyzer.c
	$(CC) $(CFLAGS) analyzer.c -o analyzer

clean:
	rm -f analyzer
