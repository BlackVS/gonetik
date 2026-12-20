# Gonetik Community v0.19.0

### Changed

- **Check DNS** now shows a color-coded result for each check and suggests
  what to do next. Compare **Router DNS**, **Gonetik TLS** and **Router Fetch**
  to see whether the router can resolve names, Gonetik can verify the provider's
  certificate and the router can reach the DoH service over verified HTTPS.
  A successful lookup alone cannot identify the upstream server. Historical
  log entries are shown separately from current results.
