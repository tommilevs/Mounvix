#!/usr/bin/env python3
"""Disposable stdio bridge to precisely one Linux IPv4 loopback test port.

Launched under a bounded timeout by the Windows integration runner only.
No listener, DNS resolution, forwarding to other hosts, package installs,
configuration changes or logging of HTTP content.
"""
import os
import socket
import sys
import threading

if len(sys.argv) != 2 or not sys.argv[1].isdigit():
    sys.exit(2)
port = int(sys.argv[1])
if not 1 <= port <= 65535:
    sys.exit(2)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
    conn.settimeout(3)
    conn.connect(("127.0.0.1", port))
    conn.settimeout(15)

    def upload():
        try:
            while True:
                data = os.read(0, 65536)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    sender = threading.Thread(target=upload, daemon=True)
    sender.start()
    try:
        while True:
            data = conn.recv(65536)
            if not data:
                break
            view = memoryview(data)
            while view:
                n = os.write(1, view)
                if n <= 0:
                    raise OSError("closed stdio")
                view = view[n:]
    except OSError:
        pass
