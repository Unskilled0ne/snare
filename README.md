# snare

Suricata detection rules, tested with attack traffic and normal traffic.

Each attack must trigger its own rule. Normal traffic must trigger none.

## Rules

| SID | Detects | Test traffic |
|---|---|---|
| 9000001 | DNS query to a known bad domain | `c2.evil-example.net` |
| 9000002 | Path traversal | `GET /download?f=../../../../etc/passwd` |
| 9000003 | Nikto web scanner | `User-Agent: Nikto/2.1.5` |
| 9000004 | C2 beacon marker | TCP payload with `BEACONv2` |
| 9000005 | Possible DNS exfiltration | Query to `*.exfil-example.xyz` |

The rules are in [`rules/local.rules`](rules/local.rules).

## Run

Requires Docker.

```bash
bash tests/run_detect.sh
```

[`gen_pcaps.py`](harness/gen_pcaps.py) creates the traffic with scapy, Suricata replays it, and [`score.py`](harness/score.py) checks the alerts.

## Add a rule

1. Create the traffic in `gen_pcaps.py` as `pcaps/<SID>_<name>.pcap`.
2. Add the rule to `rules/local.rules` with the same SID.

## Limits

- Each attack is a single packet, so stream reassembly and evasion are not tested.
- The normal traffic set is small.
- Domains and markers are lab values, not real indicators.

## License

[MIT](LICENSE)
