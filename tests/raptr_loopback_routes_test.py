"""Exercise the benchmark's per-process loopback routing through the host TCP stack."""
import os
from pathlib import Path
import platform
import socket
import subprocess
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1]/'scripts/raptr_loopback_routes.c'
CLIENT = '''#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 5) return 1;
    for (int i=1; i<5; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a = {.sin_len = sizeof(a), .sin_family = AF_INET,
            .sin_port = htons(atoi(argv[i])), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        int status = connect(fd, (struct sockaddr *)&a, sizeof(a));
        if (i < 4 && (status != 0 || write(fd, &i, 1) != 1)) return 2;
        if (i == 4 && (status != -1 || errno != EACCES)) return 3;
        close(fd);
    }
    return 0;
}
'''


@unittest.skipUnless(platform.system() == 'Darwin', 'November native executable targets macOS')
class TestLoopbackRoutes(unittest.TestCase):
    def test_source_private_redirect_and_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            library = tmp/'router.dylib'
            client = tmp/'client'
            (tmp/'client.c').write_text(CLIENT)
            subprocess.run(['clang', '-dynamiclib', str(SOURCE), '-o', str(library)], check=True)
            subprocess.run(['clang', str(tmp/'client.c'), '-o', str(client)], check=True)
            sockets = []
            try:
                for _ in range(7):
                    server = socket.socket()
                    sockets.append(server)
                    server.bind(('127.0.0.1', 0))
                    server.listen()
                    server.setblocking(False)
                ports = [s.getsockname()[1] for s in sockets]
                env = dict(os.environ, DYLD_INSERT_LIBRARIES=str(library), DELUGI_BENCH_LOOPBACK_PEERS=
                           ','.join(f'{ports[i]}={ports[i+3]}' for i in range(3)))
                subprocess.run([str(client), *map(str, [*ports[:3], ports[6]])], env=env, check=True)
                for i, server in enumerate(sockets):
                    if 3 <= i <= 5:
                        connection, _ = server.accept()
                        with connection:
                            self.assertEqual(connection.recv(1), bytes([i-2]))
                    else:
                        with self.assertRaises(BlockingIOError):
                            server.accept()
            finally:
                for server in sockets:
                    server.close()


if __name__ == '__main__':
    unittest.main()
