#pragma once
#include <pthread.h>
#include <unistd.h>
#include <utility>
using TaskHandle_t = void *;
inline void vTaskDelay(int ms) { usleep(ms * 1000); }
inline void vTaskDelete(TaskHandle_t) {}
inline int xTaskCreate(void (*run)(void *), const char *, int, void *arg, int, TaskHandle_t *) {
  using Start = std::pair<void (*)(void *), void *>;
  pthread_t t;
  auto start = [](void *p) -> void * { auto s = *(Start *) p; delete (Start *) p; s.first(s.second); return nullptr; };
  return pthread_create(&t, nullptr, start, new Start(run, arg)) == 0 && pthread_detach(t) == 0;
}
