# Elasticsearch in the lab

Provisioned 2026-11-18 by `scripts/provision-elastic.sh`. Verified end to end from the host
through the repo's own sink and executor.

| | |
|---|---|
| Version | Elasticsearch 9.5.6 (single node) |
| URL (from the host) | `https://192.168.7.128:9200` |
| URL (from the guest) | `https://127.0.0.1:9200` |
| Credentials | `/root/elastic-credentials.txt` in the guest; `data/vm/elastic-credentials.txt` on the host |
| CA cert | `/root/http_ca.crt` and `/etc/elasticsearch/certs/http_ca.crt`; `data/vm/http_ca.crt` on the host |
| Heap | 3 GB (`/etc/elasticsearch/jvm.options.d/heap.options`) |
| Index | `cowrie`, 0 replicas, explicit ECS mapping |
| Snapshots | `clean-install-2026-11-18`, `elastic-green-2026-11-18` |

Run the check any time:

```bash
py -3.12 scripts/check-elastic.py --url https://192.168.7.128:9200 --limit 2000
```

It uses `ElasticBulkSink` and `ElasticExecutor` — not curl — so a pass means the code that
will drive the lab actually works.

---

## Install, and why it needed the network

Elasticsearch is not in Ubuntu's repos, so the guest needed NAT for the install and then went
back to host-only. That order matters: host-only means no package installs, and the snapshot
makes the round trip free.

```
NAT  -> apt install -> configure -> verify from host
     -> shutdown -> sed the vmx -> boot -> verify again -> snapshot
```

## Four things that went wrong

**1. `cluster.initial_master_nodes` clashes with single-node.** The package ships it, and
Elasticsearch refuses to boot with both it and `discovery.type: single-node`:

```
setting [cluster.initial_master_nodes] is not allowed when [discovery.type] is set to [single-node]
```

The provisioning script comments it out rather than deleting it, so the original intent stays
visible in the file.

**2. `gpg --dearmor` needs `--batch --yes` over a non-interactive SSH session.** Without it
it tries to open `/dev/tty` and dies with `cannot open '/dev/tty': No such device or address`.

**3. The TLS leaf is minted for the address at install time.** Its SANs were
`DNS:soc-siem, DNS:localhost, IP:192.168.183.138, IP:127.0.0.1` — the NAT address. Switching
to host-only moved the guest to `192.168.7.128`, so the chain verified but the name did not:

```
CERTIFICATE_VERIFY_FAILED: IP address mismatch, certificate is not valid for '192.168.7.128'
```

Two honest fixes, both supported by the sink:

- **Preferred:** connect by hostname. `DNS:soc-siem` is in the SAN, so
  `https://soc-siem:9200` plus a hosts entry passes full verification. Needs admin on the
  host to edit `C:\Windows\System32\drivers\etc\hosts`.
- **What the check script does by default:** `verify_hostname=False`. The chain is still
  verified against the pinned lab CA (`CERT_REQUIRED`), only the name check is skipped. That
  is defensible here because the trust anchor is this lab's own CA, not the system store — an
  impostor would need a certificate signed by it. It is not defensible against the public
  internet, and the code says so.

**4. A single node should have zero replicas.** The default `number_of_replicas: 1` leaves
every replica unassigned on a one-node cluster, so the index sits at **yellow** forever and
the health check stops being a useful signal. The mapping now sets `number_of_replicas: 0`.

Also: writing credentials to `/tmp` was a mistake. `/tmp` is cleared on reboot and the
generated `elastic` password is not recoverable, so they live in `/root/` now. The host copy
in `data/vm/` was what saved the first run.

## Verification, as run

```
cluster: soc-lab, status green, 1 node, 0 unassigned shards
replay:  2000 events in 0.64s (3,125 events/s)
index:   cowrie

-- top brute-force sources
   attempts | source.ip
   180 | 203.0.113.13
   15  | 203.0.113.98
   ...

-- most-tried usernames
   n   | user.name
   137 | postgres
   135 | ubuntu
   ...

-- event mix
   n    | event.action
   1005 | cowrie.login.failed
   411  | cowrie.session.connect
   ...
```

Heap sits at 11% of 3 GB with 2,600 documents indexed. An 8 GB guest running a 3 GB heap has
about 3.8 GB available for everything else, which is the headroom the replay harness needs.

## Configuration as it stands

```yaml
cluster.name: soc-lab
node.name: soc-siem
discovery.type: single-node
network.host: 0.0.0.0        # listens on whatever interface the VM has
http.port: 9200
xpack.ml.enabled: false      # RAM-hungry; not part of the eval
ingest.geoip.downloader.enabled: false   # would try to fetch a DB with no internet
```

Security stays **on**. Disabling it would be the easy move and the wrong one: half the point of
the lab is that the agent's credentials and transport are a real, bounded thing.
