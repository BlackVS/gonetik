# Gonetik Community v0.21.2

### Fixed

- You can dismiss an error at the top of the page with ×. Opening another action dialog or pressing a submit button also clears the previous error, so it no longer appears alongside newly generated recovery codes.
- If staging the replacement binary fails before the rename and no edition conversion changed stored data, run `gonetik upgrade recover`. If it lists the previous version as the restart target, correct the failure and run `gonetik upgrade recover --confirm` to verify and restart that version. Retry the upgrade separately.
- When stored security keys are unavailable and a recovery code is the only usable second factor, sign-in opens the recovery form. Gonetik also prevents you from disabling the authenticator if that would remove your remaining way to sign in.
- The Community installer now explains that custom certificates and Let's Encrypt require Home or Pro before asking any setup questions. Use `--tls self-signed` in Community.
