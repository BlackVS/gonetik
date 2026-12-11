# Authentication policy origin

The common login flow was adapted from the first-party `gosec2fa/authflow`
package at v0.5.0, as vendored at Gonetik commit
94ac37d1291602c850da64698e69c0a6acd8e3cd. Password verification, TOTP,
recovery codes, sealing, rate limits and pending-handle primitives still use
that dependency. All editions now use this same policy implementation.

The adaptation replaces its concrete WebAuthn manager with a typed ceremony
adapter and reads stored factors independently of installed adapters. Optional
credential implementations remain outside the common package. The upstream
vendored source is unchanged. The Community export must include this package
under the scoped first-party grant and the dependency notices.
