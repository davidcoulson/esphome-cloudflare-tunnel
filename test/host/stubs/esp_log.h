#pragma once
#include <cstdio>
#define ESP_LOGE(t, f, ...) fprintf(stderr, "E " f "\n", ##__VA_ARGS__)
#define ESP_LOGW(t, f, ...) fprintf(stderr, "W " f "\n", ##__VA_ARGS__)
#define ESP_LOGI(t, f, ...) fprintf(stderr, "I " f "\n", ##__VA_ARGS__)
#define ESP_LOGD(t, f, ...) fprintf(stderr, "D " f "\n", ##__VA_ARGS__)
#define ESP_LOGCONFIG ESP_LOGI
