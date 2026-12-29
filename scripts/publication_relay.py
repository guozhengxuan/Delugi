"""One authenticated-SSH invocation sends or receives one release over WireGuard.

No daemon, directory listing, requested paths, peer keys or Internet listeners.
The inputs, including the complete SHA-256, always come from the controller.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import select
import socket
import sys
import tempfile
import time


def check(path, size, digest):
    if path.is_symlink() or not path.is_file() or path.stat().st_size != size:
        raise ValueError('regional archive length or file type mismatch')
    with path.open('rb') as source:
        if hashlib.file_digest(source, 'sha256').hexdigest() != digest:
            raise ValueError('regional archive digest mismatch')


def store(stream, destination, size, digest):
    """Publish atomically and never overwrite an existing or symlinked path."""
    with tempfile.NamedTemporaryFile(dir=destination.parent) as temp:
        remaining = size
        while remaining:
            data = stream.recv(min(remaining, 1024**2))
            if not data:
                raise ValueError('truncated regional archive')
            remaining -= len(data)
            temp.write(data)
        if stream.recv(1):
            raise ValueError('oversized regional archive')
        temp.flush()
        check(Path(temp.name), size, digest)
        try:
            os.link(temp.name, destination)
        except FileExistsError:
            check(destination, size, digest)


def serve(listener, peers, path, size, digest):
    check(path, size, digest)
    listener.listen(len(peers))
    print(listener.getsockname()[1], flush=True)
    deadline = time.monotonic() + 90

    def copy(stream):
        with stream, path.open('rb') as source:
            stream.settimeout(30)
            if stream.sendfile(source, count=size) != size:
                raise ValueError('regional archive changed during transfer')

    pending = set(peers)
    with ThreadPoolExecutor(max_workers=min(8, len(peers))) as workers:
        copies = []
        while pending:
            # SSH stdin closes if the controller aborts, including on worker failure.
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError('regional publication expired')
            ready, _, _ = select.select([listener, sys.stdin], [], [], remaining)
            if sys.stdin in ready or listener not in ready:
                raise RuntimeError('regional publication cancelled or expired')
            stream, (ip, _) = listener.accept()
            if ip not in pending:
                stream.close()
                continue
            pending.remove(ip)
            copies.append(workers.submit(copy, stream))
        for future in copies:
            future.result()


def main(request):
    path = Path(request['path'])
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as stream:
        # Never fall back to a public or default interface on a routing error.
        stream.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, request['interface'].encode() + b'\0')
        stream.bind((request['local'], 0))
        if 'peers' in request:
            serve(stream, request['peers'], path, request['size'], request['sha256'])
        else:
            stream.settimeout(30)
            stream.connect((request['seed'], request['port']))
            store(stream, path, request['size'], request['sha256'])


if __name__ == '__main__':
    main(json.loads(sys.argv[1]))
