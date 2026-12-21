# Changelog

All notable changes to **Vault Ponytail** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), grouped chronologically by release date from the merged pull requests on `main`.

## [Unreleased]

## 2026-12-21

### Added
- Accuracy evaluation harness (`eval/`) with 138 real `hashicorp/vault` issue log snippets, 66 healthy `[INFO]` lines, a deterministic 1-in-5 holdout split, and a CI regression ratchet (`npm run eval -- --check`) ([#24](https://github.com/owenzorrin/vault-ponytail/pull/24)).

### Changed
- Improved Tier 1 matcher accuracy on real Vault logs (Top-1 acceptable `71.5% -> 95.9%`, untouched holdout `74.1% -> 81.5%`, healthy lines `92.4% -> 100%`) by expanding real-world log patterns across 17 catalog entries, adding `core.autoseal` logger affinity, preferring subsystem-specific matches over generic transport/auth catch-alls, and suppressing fuzzy-only error cards on `[INFO]`-only input ([#26](https://github.com/owenzorrin/vault-ponytail/pull/26)).
- Clarified remediation guidance for bbolt's 32 KiB `key too large` limit in `raft-max-entry-size` and SecretID accessor lookup failures in `auth-approle` ([#26](https://github.com/owenzorrin/vault-ponytail/pull/26)).

### Fixed
- Prevented overly broad patterns (`transit-key-not-found`, `seal-transit` 403, `token-permission-denied`, `raft-heartbeat-election`) from false-matching unrelated Azure Key Vault, GCP CKMS, etcd, and healthy Raft `[INFO]` lines ([#26](https://github.com/owenzorrin/vault-ponytail/pull/26)).

## 2026-12-17

### Changed
- Refreshed `README.md` to reflect the current feature set, development commands, project layout, and data-generation notes ([#23](https://github.com/owenzorrin/vault-ponytail/pull/23)).

## 2026-12-16

### Fixed
- Inferred the year for yearless syslog/journald timestamps across New Year rollovers and mixed ISO/syslog logs ([#21](https://github.com/owenzorrin/vault-ponytail/pull/21)).
- Simplified syslog year assignment and fixed east-of-UTC live log dating ([#22](https://github.com/owenzorrin/vault-ponytail/pull/22)).

## 2026-12-15

### Added
- Version-aware official HashiCorp Vault documentation links (`v1.15.x`–`v1.21.x`, verified per-archive in `src/data/vault-doc-versions.json`) and release-specific behavior caveats across result cards, Explorer, NoMatch, and Markdown exports ([#18](https://github.com/owenzorrin/vault-ponytail/pull/18)).
- Support for Vault `log_format = "json"` server logs via hclog normalization and client-side redaction for Vault unseal/recovery keys (text, JSON `vault operator init`, and CLI shares), AWS secret keys, and Consul/Nomad/Vault token headers ([#19](https://github.com/owenzorrin/vault-ponytail/pull/19)).

## 2026-12-14

### Added
- Tier 2 inner wrapped-error indexing: 3,776 `fmt.Errorf`/`errors.New` templates mined from Vault source (`src/data/vault-inner-errors.json`) with literal-anchor pre-filtering, non-overlapping outer+inner matching, and Explorer filtering ([#17](https://github.com/owenzorrin/vault-ponytail/pull/17)).

### Fixed
- Indexed playbook version badges (`v>=x.y`) in Explorer search and persisted Explorer search/filter state in the URL hash across navigation ([#16](https://github.com/owenzorrin/vault-ponytail/pull/16)).

## 2026-12-08

### Added
- Searchable **Playbook & KB Explorer** mode to browse and filter all curated playbooks, auto-indexed log templates, and KB/docs articles without pasting logs, plus shareable `#playbook=<id>` deep links ([#15](https://github.com/owenzorrin/vault-ponytail/pull/15)).

## 2026-12-07

### Added
- **Vault JSON audit-log error triage** with auto-detection of `audit.log` NDJSON, error grouping by path/error/IP/principal/namespace, 5-minute burst alerts (403s, lockouts, rate-limit quotas, WAL overload), playbook linking, and scrubbed ticket export ([#13](https://github.com/owenzorrin/vault-ponytail/pull/13)).

### Fixed
- Fixed mixed audit/server-log Incident Timeline line numbering, excluded audit-only matches from server-log timeline frequency counts, and wrapped long alert commands on narrow (390px) viewports ([#14](https://github.com/owenzorrin/vault-ponytail/pull/14)).

## 2026-12-06

### Added
- Client-side **`vault debug` / `hcdiag` bundle inspector** supporting `.tar.gz`/`.tgz`/`.tar` archives (including nested tarballs) and standalone diagnostic JSONs (`server_status.json`, `replication_status.json`, `config.json`, `host_info.json`, `metrics.json`, `results.json`) with health checks, bundled log handoff, and scrubbed Markdown export ([#12](https://github.com/owenzorrin/vault-ponytail/pull/12)).

## 2026-12-04

### Added
- **Ticket-ready Markdown export** with client-side secret redaction (tokens, PEM keys, JWTs, AWS keys, passwords, emails, IPv4/IPv6 addresses) and preview/copy/download actions ([#9](https://github.com/owenzorrin/vault-ponytail/pull/9)).
- **Log file upload** (`.log`, `.txt`, `.json`, `.gz` via browser `DecompressionStream`) and **Incident Timeline** analysis with timestamp parsing, severity counts, activity histogram, frequency badges, and **First in cascade** root-cause highlighting ([#10](https://github.com/owenzorrin/vault-ponytail/pull/10)).

### Fixed
- Unstuck the input panel on narrow viewports (`<= 960px`) so it no longer overlaps the incident timeline and result headings on scroll ([#11](https://github.com/owenzorrin/vault-ponytail/pull/11)).

## 2026-12-02

### Added
- **Tier 2** auto-indexed Vault & Enterprise server log fallback (1,607 templates) and **Tier 3** smart NoMatch KB/docs ranking ([#8](https://github.com/owenzorrin/vault-ponytail/pull/8)).
- 24 Vault Enterprise playbooks covering WAL overload, DR/Performance replication, licensing, namespaces, Sentinel, and HSM/sealwrap ([#6](https://github.com/owenzorrin/vault-ponytail/pull/6)).
- `auth-user-locked-out` playbook for Vault user lockout errors ([#7](https://github.com/owenzorrin/vault-ponytail/pull/7)).

## 2026-11-27

### Added
- Initial **Vault Ponytail** Vite + React web application for browser-local HashiCorp Vault log troubleshooting with Internal/External classification, troubleshooting checklists, and GitHub Pages deployment ([#1](https://github.com/owenzorrin/vault-ponytail/pull/1)).
- Vault version selector (`1.15.x` through latest) with version-range filtering ([#2](https://github.com/owenzorrin/vault-ponytail/pull/2)).
- Ranked **Related articles** from official HashiCorp Vault documentation on each match card ([#3](https://github.com/owenzorrin/vault-ponytail/pull/3)).
- 114 verified IBM Support Vault KB articles integrated into ranked results ([#4](https://github.com/owenzorrin/vault-ponytail/pull/4)).
- Expanded sample log presets across all subsystems with subsystem filtering ([#5](https://github.com/owenzorrin/vault-ponytail/pull/5)).
