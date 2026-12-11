# Changelog

## 1.3.0

### Added

- Support for mbedTLS 3.x, as shipped by Arduino-ESP32 3.x and ESP-IDF 5.
  The library keeps building against mbedTLS 2.28 (Arduino-ESP32 2.x).

### Fixed

- mbedTLS 3: the private key is parsed with the server's DRBG, which
  `mbedtls_pk_parse_key()` now requires (it was a build error).
- `DualHttpHttps` example: builds with mbedTLS 3, which has no test
  certificate; HTTPS then starts only with `/cert.der` and `/key.der` in
  LittleFS.

## 1.2.0

### Added

- `QUARKX_TLS_REJECT_SNI_HOSTNAMES` (default `0`): the HTTPS server aborts,
  with an `unrecognized_name` alert and before any key exchange, handshakes
  whose SNI names a host. Clients connecting by IP address send no SNI and
  are served normally; IPv4 literals sent as SNI are accepted. Meant for
  servers reached by IP behind a wildcard DNS, where every app on a client
  otherwise costs a full, failing handshake.
- `Server::rejectedSniHandshakes()`: number of handshakes aborted this way
  (always `0` with the option off).

### Changed

- `Server` is no longer copyable or movable (it holds an atomic counter).
  Copying a server, with its listening socket, was never meaningful.

## 1.1.0

### Fixed

- A client that connected and then stopped sending (or stopped reading the
  response) could block `poll()` forever, over plain HTTP and during or after
  the TLS handshake. Socket timeouts are now treated as errors instead of
  being retried indefinitely.
- After a handler wrote its own `Connection: close` response, the server
  still waited for another request on the same connection. It now closes as
  soon as the handler returns unless the response advertised keep-alive.
- The `Connection` request header is parsed as a token list
  (`Upgrade, Keep-Alive`); `close` always wins.
- The wait for the next request on a keep-alive connection now honours
  `QUARKX_KEEPALIVE_MS`, as documented.
- Client connections whose socket cannot be made blocking or given a timeout
  are closed instead of being served unprotected.
- Build fixes: request-line parser const-correctness (strict C++ standard
  libraries) and missing includes in the `DualHttpHttps` example.

### Security

- HTTPS server: TLS 1.2 minimum and forward-secret AES-GCM cipher suites
  only (ECDHE-ECDSA / ECDHE-RSA). TLS 1.0/1.1, CBC suites and static-ECDH
  suites are no longer negotiated. Clients limited to those cannot connect.
- Responses written by `send_basic_response()` carry
  `X-Content-Type-Options: nosniff`.

### Added

- `request_header(name)`: handlers can read any header of the current
  request (case-insensitive name; `nullptr` if absent or outside a handler).
- `QUARKX_REQUEST_TIMEOUT_MS` (default `10000`): once a request has started,
  its line, headers and body must arrive within this time. Requests whose
  body cannot be read or drained in time are dropped without calling the
  handler.
- Host-side unit tests (`pio test -e native`).

### Changed

- `QUARKX_HEADER_MAX_COUNT` default raised from `16` to `24` (about 2 KB more
  stack per request while headers are parsed).

### Documentation

- README now describes the single-connection `poll()` model, what
  `QUARKX_MAX_CLIENTS` means, all timeouts, the keep-alive rules and the TLS
  heap footprint, and corrects several outdated statements.
