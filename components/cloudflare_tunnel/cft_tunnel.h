#pragma once
// Cloudflare Tunnel connector: TLS to the edge, HTTP/2 server on that connection, Cap'n Proto registration on the
// control stream, remote ingress configuration, and a Backend that serves the HTTP streams.
#include <cstdint>

#include "lwip/sockets.h"

#include "cft_proto.h"
#include "cft_rpc.h"

namespace cft {

constexpr unsigned MAX_APP_STREAMS = 4;
constexpr size_t STREAM_WINDOW = 8192;  // request body bytes the edge may send ahead of consume()

struct Request {
  int32_t stream;
  const Header *headers;
  size_t count;
  bool end_stream, websocket;
  Bytes get(const char *lowercase_name) const;
};

class Backend {
 public:
  virtual ~Backend() = default;
  virtual bool network_ready() = 0;
  virtual bool time_valid() = 0;  // TLS certificate checks need a sane clock
  virtual size_t local_ip(uint8_t out[16]) = 0;  // bytes written: 4 (IPv4), 16 (IPv6) or 0 (none)
  // All of these run on the tunnel task and must not block.
  virtual bool request(const Request &r) = 0;                       // false: refuse the stream
  // Request body; false: cancel the stream. After a 101 response the backend must consume() what it has dealt with.
  virtual bool data(int32_t stream, Bytes chunk, bool end) = 0;
  enum ReadResult { READ_OK, READ_DEFER, READ_FAIL };               // DEFER: call Tunnel::resume() later
  virtual ReadResult read(int32_t stream, uint8_t *buf, size_t cap, size_t *n, bool *eof) = 0;
  virtual void closed(int32_t stream) = 0;
  virtual void poll() = 0;  // once per loop
  virtual int wait_for(fd_set *readable, fd_set *writable) = 0;  // add sockets that end the loop wait; highest, or -1
};

struct Config {
  const char *token, *hostname, *version, *arch;
  unsigned streams;
  Backend *backend;
};

class Tunnel {
 public:
  bool start(const Config &config);
  void stop();                          // asks the task to unregister and exit
  const char *status() const { return status_; }
  bool online() const { return online_; }

  // For the Backend, from the tunnel task. Status 101 accepts a WebSocket request.
  bool respond(int32_t stream, unsigned status, const Header *headers, size_t count, bool from_origin);
  void resume(int32_t stream);
  void consume(int32_t stream, size_t n);  // lets the edge send n more bytes
  void reset(int32_t stream, uint32_t http2_error);

  struct Impl;

 private:
  friend struct Impl;
  Impl *impl_{nullptr};
  const char *volatile status_{"Stopped"};
  volatile bool online_{false};
};

}  // namespace cft
