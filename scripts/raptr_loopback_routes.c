/* Benchmark-only macOS connect routing for the 4 or 20 owned Raptr processes.
 * The signed run configuration stays byte-identical at all replicas. Each
 * child maps exactly its remote 127.0.0.1 peer ports to source-specific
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
enum { MAX_PEERS = 19 };
static uint16_t peer_ports[MAX_PEERS], proxy_ports[MAX_PEERS];
static unsigned peer_count;

static void load_routes(void) {
    const char *value = getenv("DELUGI_BENCH_LOOPBACK_PEERS");
    if (!value) _exit(78);
    for (;;) {
        unsigned peer, proxy;
        int consumed = 0;
        if (peer_count == MAX_PEERS ||
            sscanf(value, "%5u=%5u%n", &peer, &proxy, &consumed) != 2 ||
            !peer || peer > 65535 || !proxy || proxy > 65535 || peer == proxy)
            _exit(78);
        for (unsigned j = 0; j < peer_count; j++)
            if (htons(peer) == peer_ports[j] || htons(proxy) == proxy_ports[j] ||
                htons(peer) == proxy_ports[j] || htons(proxy) == peer_ports[j]) _exit(78);
        peer_ports[peer_count] = htons((uint16_t)peer);
        proxy_ports[peer_count++] = htons((uint16_t)proxy);
        value += consumed;
        if (!*value) break;
        if (*value++ != ',') _exit(78);
    }
    if (peer_count != 3 && peer_count != MAX_PEERS) _exit(78);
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
        for (unsigned i = 0; i < peer_count; i++) {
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
