#!/usr/bin/env python3
"""Servers and probes for tests/egress/run.sh.

net.py outside RECORD CERT KEY RESOLVER
                               the servers "on the Internet"; each visit is one line.
                               RESOLVER is the address that DNS questions go to
net.py serve PORT              a small web server on every address of this machine
net.py model                   a stand-in for Ollama that connects out when asked
net.py tcp ADDRESS PORT        one connection attempt: open, refused or no answer
net.py udp ADDRESS PORT NAME   one DNS question: sent or refused
net.py ping ADDRESS            one ping: answered, refused or no answer
net.py hold ADDRESS PORT FILE  a connection that is used again once FILE exists
"""

import errno
import http.server
import os
import socket
import ssl
import struct
import sys
import threading
import time

WAIT = 4  # seconds before "no answer"


def refusal(error, start):
    name = errno.errorcode.get(error.errno, str(error))
    return f"refused: {name} after {time.monotonic() - start:.1f} s"


def tcp(address, port):
    start = time.monotonic()
    try:
        socket.create_connection((address, port), timeout=WAIT).close()
    except TimeoutError:
        return "no answer"
    except OSError as error:
        return refusal(error, start)
    return "open"


def udp(address, port, name):
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    question = struct.pack(">6H", 1, 0x0100, 1, 0, 0, 0) + labels + struct.pack(">BHH", 0, 1, 1)
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    start = time.monotonic()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        try:
            sock.sendto(question, (address, port))
        except OSError as error:
            return refusal(error, start)
    return "sent"


def ping(address):
    """An ICMP echo over the kind of socket that needs no privileges; it has no port."""
    start = time.monotonic()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
        sock.settimeout(WAIT)
        try:
            sock.sendto(struct.pack(">BBHHH", 8, 0, 0, 0, 1) + b"data", (address, 0))
            sock.recv(64)
        except TimeoutError:
            return "no answer"
        except OSError as error:
            return refusal(error, start)
    return "answered"


def hold(address, port, signal):
    with socket.create_connection((address, port), timeout=WAIT) as sock:
        sock.sendall(b"one")
        print("open" if sock.recv(16) == b"one" else "no echo", flush=True)
        while not os.path.exists(signal):
            time.sleep(0.1)
        try:
            sock.sendall(b"two")
            print("still open" if sock.recv(16) == b"two" else "cut", flush=True)
        except OSError:
            print("cut", flush=True)


class Record:
    """One line per visit, on disk as soon as it happens."""

    def __init__(self, path):
        self.lock = threading.Lock()
        self.file = open(path, "a", buffering=1, encoding="utf-8")

    def add(self, *words):
        with self.lock:
            self.file.write(" ".join(str(word) for word in words) + "\n")


def web(peer, tls):
    try:
        with peer:
            peer.settimeout(WAIT)
            stream = tls.wrap_socket(peer, server_side=True) if tls else peer
            stream.recv(4096)
            stream.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
            stream.close()
    except OSError:
        pass  # a visitor that hangs up is not the test's concern


def echo(peer, _):
    try:
        with peer:
            while data := peer.recv(4096):
                peer.sendall(data)
    except OSError:
        pass


def listen(port, visit, record=None, tls=None):
    """Accept IPv4 and IPv6 visitors on every address, each in a thread of its own."""
    server = socket.create_server(("::", port), family=socket.AF_INET6, dualstack_ipv6=True)

    def accept():
        while True:
            peer, _ = server.accept()
            if record:
                record.add("tcp", peer.getsockname()[0].removeprefix("::ffff:"), port)
            threading.Thread(target=visit, args=(peer, tls), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


def questions(record, resolver):
    """Write down the name in every DNS question, and answer none."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((resolver, 53))
        while True:
            packet = sock.recv(4096)
            labels, at = [], 12
            while at < len(packet) and packet[at]:
                labels.append(packet[at + 1 : at + 1 + packet[at]].decode("latin-1"))
                at += 1 + packet[at]
            record.add("udp", 53, ".".join(labels))


def outside(path, certificate, key, resolver):
    record = Record(path)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificate, key)
    listen(80, web, record)
    listen(443, web, record, tls)
    listen(8443, web, record, tls)
    listen(7, echo, record)
    questions(record, resolver)


class Model(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        ask = self.path.strip("/").split("/")
        if ask[0] == "tcp":
            text = tcp(ask[1], int(ask[2]))
        elif ask[0] == "udp":
            text = udp(ask[1], int(ask[2]), ask[3])
        elif ask[0] == "cloud":
            text = os.environ.get("OLLAMA_NO_CLOUD", "not set")
        else:
            text = "Ollama is running"
        body = text.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    command, *rest = sys.argv[1:]
    if command == "outside":
        outside(*rest)
    elif command == "serve":
        listen(int(rest[0]), web)
        threading.Event().wait()
    elif command == "model":
        http.server.ThreadingHTTPServer(("127.0.0.1", 11434), Model).serve_forever()
    elif command == "tcp":
        print(tcp(rest[0], int(rest[1])))
    elif command == "udp":
        print(udp(rest[0], int(rest[1]), rest[2]))
    elif command == "ping":
        print(ping(rest[0]))
    elif command == "hold":
        hold(rest[0], int(rest[1]), rest[2])
    else:
        sys.exit(f"unknown command: {command}")


if __name__ == "__main__":
    main()
