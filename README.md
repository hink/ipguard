# btgg_ipguard

`btgg_ipguard` keeps nftables block sets in sync with data gathered from pluggable modules (currently ASN-based prefix lookups). The binary reads a JSON configuration, builds nftables interval sets for IPv4/IPv6 prefixes, and ensures drop rules reference those sets.

## Features
- Fetches announced prefixes for configured autonomous systems via the RIPE Stat API.
- Normalizes and merges overlapping CIDR ranges before inserting nftables interval elements.
- Maintains separate IPv4/IPv6 nftables sets and drop rules per blockset.
- Provides text and optional JSON logging suitable for cron/systemd units.

## Getting Started

### Prerequisites
- Go 1.24 or newer
- Linux host with nftables installed (`nft` must be on `PATH`).

### Building
```bash
go build -o ipguard ./cmd/ipguard
```

### Configuration
Copy the example configuration and tailor it to your needs:
```bash
cp config.example.json config.json
```

Each blockset entry enables a module. The ASN module requires an `asn` integer:
```json
{
  "family": "inet",
  "table": "ipguard",
  "chain": "ipguard-input",
  "set_name_prefix": "ipguard_",
  "blocksets": [
    {
      "name": "asn_11878",
      "module": "asn",
      "description": "AS11878 Tzulo, Inc",
      "block": true,
      "config": {
        "asn": 11878
      }
    }
  ]
}
```

The loader enforces UTF-8, rejects unknown fields, and fails on trailing data. A typo like `"blok": true` will abort startup, making misconfiguration obvious.

### Running
```bash
sudo ./ipguard --config ./config.json
```

Flags:
- `--config` – path to JSON configuration (defaults to `./config.json`).
- `--json-log` – optional path to write JSON-formatted logs alongside stderr text logs.
- `--timeout` – maximum runtime (default two minutes).

On success, the tool ensures nftables sets named `<set_name_prefix><blockset>_{v4,v6}` exist and that drop rules reference them. Inspect the live ruleset with:
```bash
sudo nft list table inet ipguard --handle
```

## Development

Run compilation/tests with a local build cache to avoid permission issues:
```bash
GOCACHE=$(pwd)/.gocache go test ./...
```

Code uses gofmt and default tooling; no additional linters are configured. When adding new modules, register them by blank-importing the package from the binary or introducing a module registry.

## License

This project has not declared a license. Add one before distributing binaries.
