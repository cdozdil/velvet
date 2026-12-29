"""Clients that leave a stream in the middle.

abort.py PORT COUNT     COUNT clients one after the other, every other one with a RST
abort.py PORT hold FILE one client that creates FILE once it streams, and reads until the server ends it
"""

import socket
import struct
import sys
import time

port, what = int(sys.argv[1]), sys.argv[2]


def start() -> socket.socket:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(b"GET /film HTTP/1.1\r\nHost: tv\r\nRange: bytes=5-\r\n\r\n")
    got = 0
    while got < 100_000:
        chunk = s.recv(65536)
        assert chunk, "the server ended the stream"
        got += len(chunk)
    return s


if what == "hold":
    s = start()
    open(sys.argv[3], "w").close()
    try:
        while s.recv(65536):
            time.sleep(0.001)
    except OSError:
        pass
else:
    for i in range(int(what)):
        s = start()
        if i % 2:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
