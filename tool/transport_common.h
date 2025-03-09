// Copyright 2014 The BoringSSL Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef OPENSSL_HEADER_TOOL_TRANSPORT_COMMON_H
#define OPENSSL_HEADER_TOOL_TRANSPORT_COMMON_H

#include <openssl/base.h>

#include <optional>
#include <map>
#include <string>
#include <string_view>
#include <utility>

#if defined(OPENSSL_WINDOWS)
OPENSSL_MSVC_PRAGMA(warning(push, 3))
#include <winsock2.h>
OPENSSL_MSVC_PRAGMA(warning(pop))
#else
#include <unistd.h>
#endif


// Abstract between Windows and POSIX socket API differences.
#if defined(OPENSSL_WINDOWS)
using Socket = SOCKET;
using SocketIOResult = int;
#else
using Socket = int;
using SocketIOResult = ssize_t;
#define INVALID_SOCKET (-1)
inline void closesocket(Socket s) { close(s); }
#endif

class OwnedSocket {
 public:
  OwnedSocket() = default;
  explicit OwnedSocket(Socket sock) : sock_(sock) {}
  OwnedSocket(OwnedSocket &&other) { *this = std::move(other); }
  ~OwnedSocket() { reset(); }
  OwnedSocket &operator=(OwnedSocket &&other) {
    reset(other.release());
    return *this;
  }

  bool is_valid() const { return sock_ != INVALID_SOCKET; }
  Socket get() const { return sock_; }
  Socket release() { return std::exchange(sock_, INVALID_SOCKET); }
  void reset(Socket sock = INVALID_SOCKET) {
    if (is_valid()) {
      closesocket(sock_);
    }
    sock_ = sock;
  }

 private:
  Socket sock_ = INVALID_SOCKET;
};

// InitSocketLibrary calls the Windows socket init functions, if needed.
bool InitSocketLibrary();

// Connect returns a socket connected to the destination given in
// |hostname_and_port|, which should be of the form "www.example.com:123", or an
// invalid socket on error.
OwnedSocket Connect(std::string_view hostname_and_port);

class Listener {
 public:
  Listener() = default;
  ~Listener() = default;

  // Init initializes the listener to listen on |port|, which should be of the
  // form "123".
  bool Init(std::string_view port);

  // Accept returns a socket connected to the listener, or an invalid socket on
  // error.
  OwnedSocket Accept();

 private:
  OwnedSocket server_sock_;
};

std::optional<uint16_t> VersionFromString(std::string_view version);

void PrintConnectionInfo(BIO *bio, const SSL *ssl,
                         const std::map<std::string, std::string> &args_map);

bool SocketSetNonBlocking(Socket sock, bool is_non_blocking);

// PrintSSLError prints information about the most recent SSL error to stderr.
// |ssl_err| must be the output of |SSL_get_error| and the |SSL| object must be
// connected to socket from |Connect|.
void PrintSSLError(FILE *file, const char *msg, int ssl_err, int ret);

bool TransferData(SSL *ssl, Socket sock);

// DoSMTPStartTLS performs the SMTP STARTTLS mini-protocol over |sock|. It
// returns true on success and false otherwise.
bool DoSMTPStartTLS(Socket sock);

// DoHTTPTunnel sends an HTTP CONNECT request over |sock|. It returns true on
// success and false otherwise.
bool DoHTTPTunnel(Socket sock, std::string_view hostname_and_port);

#endif  // !OPENSSL_HEADER_TOOL_TRANSPORT_COMMON_H
