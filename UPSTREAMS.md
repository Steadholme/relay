# Upstream source manifest

This repository preserves the upstream project identities, licenses, notices,
and attribution required by each project.

| Component | Upstream | Version | Commit | License |
| --- | --- | --- | --- | --- |
| NewAPI | `QuantumNous/new-api` | `v1.0.0-rc.23` | `0ab02020603d22e5613bc4cf46bfab06f8567769` | AGPL-3.0 with the upstream Section 7 terms and notices |
| CLIProxyAPI | `router-for-me/CLIProxyAPI` | `v7.2.119` | `6e92e3e60e64e99b6d41a08388340e7435493350` | MIT |
| CLIProxyAPI Management Center | `router-for-me/Cli-Proxy-API-Management-Center` | `v1.21.4` | `30478c539c1f06649ac78deebeff6cfc227bbe22` | MIT |

Modified NewAPI and CLIProxyAPI source is stored under `upstream/`. Production
images are built only from checked-in source and assets; they do not pull
mutable upstream application images.

The Management Center is a pinned single-file asset under `assets/cpa/`. Its
official release SHA256 is
`1d885552cc2d12b98613f31f2bc326e321c81dcbb792afb1e0b0066ecb74028e`.
The SSO-only W33D build applies `assets/cpa/trusted-gateway.patch`; the checked-in
patched asset SHA256 is
`92b4c3d879e8f7f0949e300af6d901d8134464ac076e1beb95389e6e75145392`.
The image serves this asset locally and never updates or downloads it at runtime.
