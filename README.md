# ent — non-interactive ICMP connectivity tester

`ent` runs ICMP ping tests (plus optional DNS resolution checks) against the
hosts defined in a YAML config, in parallel, with global packet rate limiting.

    ent [-c /path/to/config.yaml] [-t] [-v]

* Config is read from `/etc/ent.yaml` unless `-c <path>` is given. Where the
  config was read from is reported on stderr. If `/etc/ent.yaml` does not
  exist the built-in defaults (the top section of `config_example.yaml`) are
  used.
* `-t` only checks the configuration file that would normally be used (the
  `-c` path when given, otherwise `/etc/ent.yaml`), prints the result on
  stderr and exits without running tests. A missing default config file is
  an error in this mode; exit code is 2 on any config problem, 0 when valid.
* **stdout** contains only the final report (it is meant to be captured and
  mailed when tests cross warning/error thresholds). Everything else — config
  notices, per-test messages, progress — goes to stderr.
* In an interactive shell (stdin is a TTY) each finished test is printed as
  `[<done>/<total>] <target> <family> <status> ...`, i.e. with progress. In
  non-interactive mode the same message is printed without the progress
  counter. `-v` makes the report include all hosts, not just failed ones.

## Report

The report starts with the number of failed tests, followed by one section per
failed entry (sections separated by a blank line). Each address family of a
host and each address of an IP range/prefix is a separate entry. The section
title is `Host: <IP> [<domain, when configured>] WARNING and/or ERROR` — the
status word(s) reflect the categories that crossed their thresholds.
Categories that crossed a threshold get their name printed in CAPITALS and
the line is prefixed with `>>> ` (after the tab indentation).

## Config (see `config_example.yaml`)

* `test_groups` → up to 256 groups → up to 1024 hosts each.
* Hosts use `IPv4:` / `IPv6:` (single address, `a-b` range — suffix or full,
  CIDR) or `domain:` with optional `dns_disable_IPv4/6`, `custom_dns_server`,
  `dns_timeout_ms`, `dns_retry_count`, `ping_count`,
  `test_dns_resolution_time_{warning,error}_ms`. A range/prefix with more
  than 1024 addresses of one family, or a `domain:` with both
  `dns_disable_IPv4` and `dns_disable_IPv6` set, is a config error.
* `test_packet_loss_count_{warning,error}_percent` are counts: the number of
  individual pings over the per-packet latency thresholds
  (`test_max_packet_latency_{warning,error}_threshold_percent_ms`) that
  triggers the corresponding report category ("number of pings over latency
  warning/error threshold").
* `max_global_icmp_packets_per_second` caps all outgoing ICMP packets across
  every test; `default_test_ping_interval_ms` is the per-test spacing between
  successive pings (both are token-style global/per-test pacing limits).
* Failed entries get an optional trailing `OS ERROR: <message>` line with
  OS/network errors (socket or `sendto` failures like "network is
  unreachable", DNS resolver errors). Distinct messages are collected
  (deduplicated, capped); any such error also marks the entry as ERROR. Per
  the failed-category rule it is printed as `>>> OS ERROR: <message>`; the
  line is omitted entirely when there is no error.
* Unset keys fall back to the global section, which itself falls back to the
  built-in defaults.

## Requirements

Go 1.24+; the only external dependency is `golang.org/x/net/icmp`. Ping
datagram sockets are used when the OS allows them (`net.ipv4.ping_group_range`
on Linux), otherwise raw sockets are opened, which needs root / `CAP_NET_RAW`.

## Development

    go build ./...
    go test ./...

## License

MIT — see the [LICENCE](LICENCE) file.
