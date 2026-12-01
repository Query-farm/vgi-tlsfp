<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">vgi-tlsfp — TLS Client/Server Fingerprinting in DuckDB SQL</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-tlsfp/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-tlsfp/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-tlsfp/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-tlsfp?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/tlsfp/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-tlsfp</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

**Compute JA3, JA3S, and the base JA4 (TLS-client) fingerprints directly in SQL**
over raw `ClientHello`/`ServerHello` bytes — or over fields you already extracted
with Zeek/pcap tooling. Apply a fingerprint to a column of captured handshakes and
`GROUP BY` it to surface a C2 or bot family, then JOIN the resulting VARCHAR hashes
to certificate ([`vgi-x509`](https://github.com/Query-farm)) and flow
([`vgi-netflow`](https://github.com/Query-farm)) data to pivot from a fingerprint
to the certs and flows behind it.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/tlsfp/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'tlsfp' AS tlsfp (
  TYPE vgi,
  LOCATION 'github-auto://Query-farm/vgi-tlsfp'
);

-- Compute JA3 from ClientHello fields already parsed by a tool such as Zeek
-- (no raw bytes needed).
SELECT tlsfp.main.ja3_from_parts(
  771,
  [47,
  53,
  4865],
  [0,
  11,
  10],
  [29,
  23],
  [0]
) AS ja3;

-- JA3 from already-extracted fields (parts mode).
SELECT tlsfp.main.ja3_from_parts(
  771,
  [47,
  53,
  4865],
  [0,
  11,
  10],
  [29,
  23],
  [0]
) AS ja3;

-- Compute JA3S from fields already parsed by Zeek/pcap tooling.
SELECT tlsfp.main.ja3s_from_parts(771, 49199, [65281, 16]);
```

## Documentation

- **[Orchard: vgi-tlsfp — TLS Client/Server Fingerprinting in DuckDB SQL](https://query.farm/products/orchard/connectors/tlsfp/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/tlsfp/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
