# Changelog

## Unreleased

### Added
- **Process filter.** Narrow every report view to one process, or to a process and its children. The filter shows as a
  chip in the header and is kept in the URL hash, so a filtered view can be shared. Tables show how many rows are
  hidden. (#26)
- **DNS log (`--dns-log`, opt-in).** Records every lookup the traced tree makes: name, type, answers, result and the
  asking process, in `dns.jsonl` (`--max-dns-mb` caps its size).
  - A forwarding resolver runs in a container whose image is pinned by digest and matches each query to a process
    through `/proc`.
  - The target runs in a user and mount namespace so that `/etc/resolv.conf` points at the resolver. The process tree
    is unchanged.
  - If the log cannot start, the run continues without it and the report says why.
- **Lookups in the report.** The DNS tab has a log-status card and a "Lookups made by processes" table with a
  Connected column. Lookups also appear as timeline events and in the Markdown report.
- **Two new findings (info):** `dns-lookup-no-connection` (a name resolved, nothing connected to it) and
  `connection-skipped-resolver` (a connection to an address no lookup returned; suppressed when the log was capped or
  lost lookups).
- **Related findings.** Findings about the same connection list each other, in the report and the Markdown report.
- Resolver spike script `spikes/p0_7_resolver.sh`. (#27)

### Changed
- The README now describes 26 rules, up from 24.
- With the log on, the kernel's "contact with our own resolver" events are folded into the lookup events. Contacts
  with any other resolver stay visible.

### Documentation
- LIMITATIONS covers the DNS log: the namespace is not transparent (`sudo` and `ping` behave differently), resolvers
  that bypass it, untested cases (DoH, static or Go binaries, `nscd`, `systemd-resolved`), clock alignment, best-effort
  redaction, restricted user namespaces and the first-run image pull.
- SECURITY describes the second container and its capabilities: `NET_BIND_SERVICE`, `SYS_PTRACE`, `DAC_READ_SEARCH`.
