# Gonetik Community v0.21.1

### Fixed

- DNS checks now identify an unsupported DoH URL already configured on the router. Review **IP > DNS > Use DoH Server** in RouterOS. Gonetik expects an HTTPS hostname on port 443 and a path without percent escapes.
