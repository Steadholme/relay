# Upstream source manifest

This repository preserves the upstream project identities, licenses, notices,
and attribution required by each project.

| Component | Upstream | Version | Commit | License |
| --- | --- | --- | --- | --- |
| NewAPI | `QuantumNous/new-api` | `v1.0.0-rc.23` | `0ab02020603d22e5613bc4cf46bfab06f8567769` | AGPL-3.0 with the upstream Section 7 terms and notices |
| CLIProxyAPI | `router-for-me/CLIProxyAPI` | `v7.2.119` | `6e92e3e60e64e99b6d41a08388340e7435493350` | MIT |

The corresponding modified source is stored under `upstream/`. Production
images are built only from these checked-in sources; they do not pull mutable
upstream application images.

