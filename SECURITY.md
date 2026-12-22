# Security Policy

## Defensive-only scope

`http-security-auditor` is a defensive assessment tool. It collects HTTP response headers, cookie attributes, redirect hops, and TLS certificate metadata so operators can improve their own systems.

Do not use this software to probe, scan, or attack systems you do not own or lack explicit written authorization to test. Unauthorized scanning may be illegal.

The auditor:

- Accepts only `http` and `https` URLs
- Reads response headers and does not retain large response bodies
- Does not attempt exploitation, authentication bypass, or payload injection
- Ships an offline `demo` mode that never opens network connections

## SSRF protection

By default the fetcher resolves each hostname and refuses to connect when any resolved address is loopback, private, link-local, multicast, reserved, unspecified, shared/CGNAT (`100.64.0.0/10`), or otherwise non-global. The same check runs again on every redirect hop.

`--allow-private-ips` disables that guard and exists only for authorized local testing, such as the project's loopback end-to-end tests. Do not enable it against untrusted input.

## Responsible disclosure

If you believe you have found a vulnerability in this project, please report it privately rather than opening a public issue.

- Use GitHub private vulnerability reporting on this repository, or contact the maintainer through the repository owner profile
- Include: affected version, reproduction steps, impact, and any suggested fix
- Please avoid accessing data that is not your own and give the maintainer a reasonable window to respond before public disclosure

We will acknowledge receipt, investigate, and coordinate a fix and advisory when the report is confirmed.
