// The connection to the edge: plain TCP to 127.0.0.1:$EDGE_PORT.
#pragma once
#include <cerrno>
#include <cstdlib>
#include "lwip/sockets.h"
#define ESP_OK 0
#define ESP_TLS_ERR_SSL_WANT_READ -1
#define ESP_TLS_ERR_SSL_WANT_WRITE -2
struct esp_tls_cfg_t { const char *common_name; const unsigned char *cacert_buf; unsigned cacert_bytes; int timeout_ms; };
struct esp_tls_t { int fd = -1; };
inline esp_tls_t *esp_tls_init() { return new esp_tls_t; }
inline int esp_tls_conn_new_sync(const char *, int, int, const esp_tls_cfg_t *, esp_tls_t *t) {
  sockaddr_in to = {};
  to.sin_family = AF_INET;
  to.sin_port = htons(atoi(getenv("EDGE_PORT")));
  to.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  t->fd = socket(AF_INET, SOCK_STREAM, 0);
  return connect(t->fd, (sockaddr *) &to, sizeof to) == 0 ? 1 : -1;
}
inline void esp_tls_conn_destroy(esp_tls_t *t) { if (t->fd >= 0) close(t->fd); delete t; }
inline ssize_t esp_tls_conn_read(esp_tls_t *t, void *p, size_t n) {
  ssize_t r = recv(t->fd, p, n, 0);
  return r < 0 ? (errno == EAGAIN ? ESP_TLS_ERR_SSL_WANT_READ : -99) : r;
}
inline ssize_t esp_tls_conn_write(esp_tls_t *t, const void *p, size_t n) {
  ssize_t r = send(t->fd, p, n, 0);
  return r < 0 ? (errno == EAGAIN ? ESP_TLS_ERR_SSL_WANT_WRITE : -99) : r;
}
inline int esp_tls_get_conn_sockfd(esp_tls_t *t, int *fd) { *fd = t->fd; return ESP_OK; }
