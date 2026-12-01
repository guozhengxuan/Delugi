/* Benchmark-only macOS connect routing for the four owned Raptr processes.
 * The signed run configuration stays byte-identical at all replicas. Each
 * child maps exactly its three remote 127.0.0.1 peer ports to source-specific
 * delay proxy listeners. Local self-delivery does not use TCP.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static uint16_t peer_ports[3], proxy_ports[3];

static void load_routes(void) {
    const char *value = getenv("DELUGI_BENCH_LOOPBACK_PEERS");
    unsigned peer[3], proxy[3];
    int consumed = 0;
    if (!value || sscanf(value, "%u=%u,%u=%u,%u=%u%n", &peer[0], &proxy[0],
            &peer[1], &proxy[1], &peer[2], &proxy[2], &consumed) != 6 || value[consumed]) {
        _exit(78);
    }
    for (unsigned i = 0; i < 3; i++) {
        if (!peer[i] || peer[i] > 65535 || !proxy[i] || proxy[i] > 65535 || peer[i] == proxy[i])
            _exit(78);
        for (unsigned j = 0; j < i; j++)
            if (peer[i] == peer[j] || proxy[i] == proxy[j]) _exit(78);
        peer_ports[i] = htons((uint16_t)peer[i]);
        proxy_ports[i] = htons((uint16_t)proxy[i]);
    }
}

static int regional_connect(int fd, const struct sockaddr *address, socklen_t len) {
    if (address && address->sa_family == AF_UNIX) return connect(fd, address, len);
    if (!address || len != sizeof(struct sockaddr_in) || address->sa_family != AF_INET) {
        errno = EACCES;
        return -1;
    }
    const struct sockaddr_in *peer = (const struct sockaddr_in *)address;
    pthread_once(&init_once, load_routes);
    if (peer->sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
        for (unsigned i = 0; i < 3; i++) {
            if (peer->sin_port == peer_ports[i]) {
                struct sockaddr_in target = *peer;
                target.sin_port = proxy_ports[i];
                return connect(fd, (const struct sockaddr *)&target, sizeof(target));
            }
        }
    }
    errno = EACCES;
    return -1;
}

__attribute__((used, section("__DATA,__interpose")))
static struct { const void *replacement; const void *original; } loopback_connect = {
    (const void *)regional_connect, (const void *)connect
};
