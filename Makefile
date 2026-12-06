flags=-O2 -Wall -std=23
ldflags=lbu

.PHONY: all clean

all: ping

ping: ping.c ping.h
	gcc -g ping.c -o ping

clean:
	rm -rf ping
