# Security Policy

Report security issues privately through GitHub Security Advisories on this
repository rather than opening a public issue.

Pawcord modifies the locally installed Discord Phoenix client and injects
`payload.dll` into it. It does not collect credentials, tokens or telemetry,
and it does not make network requests of its own. Only run builds obtained
from this repository's Releases page with a matching `SHA256SUMS.txt`.
