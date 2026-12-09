#!/bin/sh
# Host-Test der Protokoll-/Kryptologik (braucht g++ und libssl-dev)
cd "$(dirname "$0")" && S=../../firmware/src
g++ -std=c++17 -Ishim -I$S host_main.cpp $S/selftest.cpp $S/paul_crypto.cpp $S/paul_proto.cpp -lcrypto -o /tmp/paul_selftest && /tmp/paul_selftest
