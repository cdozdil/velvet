"""truncate.py CERT KEY: a TLS server that answers and then drops the TCP connection.

Prints its port. An `SSLSocket` that is closed without `unwrap()` sends no close_notify.
"""

import socket
import ssl
import sys

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1], sys.argv[2])
listener = socket.create_server(("127.0.0.1", 0))
print(listener.getsockname()[1], flush=True)
while True:
    client = context.wrap_socket(listener.accept()[0], server_side=True)
    client.recv(4096)
    client.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: 1000\r\n\r\nhalf")
    client.close()
