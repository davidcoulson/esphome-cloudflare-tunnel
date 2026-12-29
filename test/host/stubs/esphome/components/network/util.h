#pragma once
#include <vector>
#include "lwip/sockets.h"
struct ip4_addr_t { uint32_t addr; };
using ip_addr_t = ip4_addr_t;
inline ip4_addr_t *ip_2_ip4(ip_addr_t *a) { return a; }
namespace esphome {
namespace network {
struct IPAddress {
  operator ip_addr_t() const { return {htonl(INADDR_LOOPBACK)}; }
  bool is_ip4() const { return true; }
};
inline bool is_connected() { return true; }
inline std::vector<IPAddress> get_ip_addresses() { return {{}}; }
}  // namespace network
}  // namespace esphome
