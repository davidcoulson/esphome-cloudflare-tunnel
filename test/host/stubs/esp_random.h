#pragma once
#include <sys/random.h>
#include <cstdint>
inline void esp_fill_random(void *p, size_t n) { (void) !getrandom(p, n, 0); }
inline uint32_t esp_random() { uint32_t v; esp_fill_random(&v, sizeof v); return v; }
