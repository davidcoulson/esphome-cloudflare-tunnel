#pragma once
#include <cstdlib>
#include "lwip/sockets.h"
namespace esphome {
namespace setup_priority { constexpr float AFTER_WIFI = 200; }
class Component {
 public:
  virtual ~Component() = default;
  virtual void setup() {}
  virtual void dump_config() {}
  virtual void on_shutdown() {}
  virtual float get_setup_priority() const { return 0; }
  void mark_failed() { exit(1); }
};
}  // namespace esphome
