// The whole component on Linux, for test_proxy.py: EDGE_PORT=... tunnel_host TOKEN HOSTNAME UPSTREAM_PORT
#include <csignal>
#include <cstdlib>
#include <unistd.h>
#include "../../components/cloudflare_tunnel/cloudflare_tunnel.h"

int main(int, char **argv) {
  static esphome::cloudflare_tunnel::CloudflareTunnel tunnel;
  static volatile sig_atomic_t stop;
  signal(SIGTERM, [](int) { stop = 1; });
  signal(SIGPIPE, SIG_IGN);
  tunnel.set_token(argv[1]);
  tunnel.set_hostname(argv[2]);
  tunnel.set_upstream_port(atoi(argv[3]));
  tunnel.add_page("/page", "text/plain", "a static page");
  tunnel.setup();
  while (!stop) usleep(20000);
  tunnel.on_shutdown();
  sleep(3);  // longer than Tunnel's graceful stop, so that the leak check sees the end of it
}
