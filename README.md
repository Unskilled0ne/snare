# snare

**Network-detection rules, proven to fire on crafted attacks and stay silent on benign traffic — in CI.**

`snare` is a Suricata rule pack with a harness that proves each rule does its
job. It crafts attack traffic with scapy, replays it through Suricata, and
asserts the matching signature fires — then replays benign traffic and asserts
nothing does. A rule that never fires is dead; a rule that fires on everything
is noise. `snare` proves each rule catches its attack and leaves normal traffic
alone.

```
crafted attack pcap  ─► suricata + snare rules ─► its SID alerts   (detected)
benign pcap          ─► suricata + snare rules ─► no alert          (no false positive)
```

## Coverage

| SID | Detection | Crafted traffic |
|---|---|---|
| 9000001 | DNS query to a known-bad C2 domain | DNS `c2.evil-example.net` |
| 9000002 | Path traversal to `/etc/passwd` | HTTP `GET /download?f=../../../../etc/passwd` |
| 9000003 | Web-scanner User-Agent (Nikto) | HTTP request with `User-Agent: Nikto/2.1.5` |
| 9000004 | C2 beacon marker in payload | TCP payload containing `BEACONv2` |
| 9000005 | Likely DNS exfiltration | DNS query to `…​.exfil-example.xyz` |

Rules live in [`rules/local.rules`](rules/local.rules); each SID matches the
leading token of its pcap filename so the harness ties an alert to the traffic
that must raise it.

## How it works

- [`harness/gen_pcaps.py`](harness/gen_pcaps.py) crafts one malicious pcap per
  technique plus a benign pcap, as **single-shot packets** (DNS over UDP, or one
  TCP PSH carrying the payload) — so detection is deterministic and needs no
  capture hardware or live hosts.
- [`tests/run_detect.sh`](tests/run_detect.sh) replays each pcap through a pinned
  Suricata image and scores `eve.json` with
  [`harness/score.py`](harness/score.py): each attack must raise exactly its SID;
  benign must raise none.

```bash
bash tests/run_detect.sh
```

Expected tail:

```
 snare detection: 6 passed, 0 failed
```

## Add a detection

1. craft the traffic in `gen_pcaps.py`, writing `pcaps/<SID>_<slug>.pcap`
2. add the rule to `rules/local.rules` with that `sid`

The harness picks it up automatically and asserts it fires.

## Limits (what this does and does not prove)

- **It proves rule logic against crafted traffic, not field coverage.** Each
  pcap is a canonical representative of its technique; a real adversary varies
  payloads, encodings and timing to evade signatures. `snare` shows each rule
  fires on its attack and not on the benign set — it is a regression harness for
  detections, not a claim of complete coverage.
- **Content/raw rules match single packets by design.** The crafted attacks put
  the payload in one packet, so the proof does not exercise TCP stream
  reassembly or multi-packet evasion; those are a deliberate next layer.
- **The benign set is small and ordinary** — enough to catch a rule that is
  obviously too broad, not a full false-positive corpus.
- **The crafted domains, markers and paths are lab values**, not indicators tied
  to any real campaign.

## License

MIT — see [LICENSE](LICENSE).
