<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/banner-dark.svg">
  <img alt="netbox-ssh-fingerprint" src="docs/images/banner-light.svg">
</picture>

NetBox plugin that keeps the SSH host keys of devices and virtual machines in NetBox, the source of
truth, and hands them out as `known_hosts` files and SSHFP records. It fetches and verifies keys from
the hosts, reports hosts without keys, changed keys, weak keys and duplicates, and shows which hosts
offer a post-quantum key exchange.

Requires NetBox 4.6.5 or newer; tested with 4.6 and 4.7.

<img src="docs/images/report.png" alt="Report" width="49%"> <img src="docs/images/host-key-mismatch.png" alt="Host key with a mismatch" width="49%">

## Why

Without a reference for host keys, the first connection to a host is a blind "yes" (trust on first
use), and automation usually runs with host key checking switched off (`StrictHostKeyChecking=no`,
`host_key_checking = False`, Paramiko's `AutoAddPolicy`). Nobody then knows whether the device on the
other end is the one they think it is.

The host key is the only thing that proves it. A hostname, an IP address or a login banner can be
taken over by anyone who controls a DNS entry, an address or a path through the network.

Operational mistakes:

- an IP address was reused, a DNS entry is stale, a device was swapped (RMA) or re-installed;
- automation pushes configuration to the wrong device;
- people learn to clear host key warnings with `ssh-keygen -R`, and then the check is worthless when it
  matters.

Attacks:

- **Man in the middle**: whoever sits in the path (a compromised router or jump host, ARP or IPv6 ND
  spoofing, a rogue DHCP or DNS answer, a hijacked route) answers in the name of the device. Without a
  checked host key the client cannot tell, and the attacker reads and alters the whole session,
  including the configuration that automation pushes.
- **Credential harvesting**: network devices mostly use password authentication, often with central
  TACACS+ or RADIUS accounts. One connection to a fake device hands over a password that works on
  every device. Public key authentication does not leak the key, but an impostor still gets
  everything typed in the session.
- **Agent forwarding**: connecting with `ssh -A` to an impostor lets it use the forwarded agent to log
  in elsewhere as the user, for as long as the session lasts.
- **Hiding in the noise**: where host key warnings are common and routinely cleared, a real attack
  raises the same warning as a re-installed server and gets waved through. With the keys in NetBox, a
  warning means something again, and a fetch tells right away whether a changed key is expected.

## What it does

### Host keys and their lifecycle

- **Per device and VM**, for the host itself and for its out-of-band interface (BMC, console), which
  runs its own SSH server. Stores the full public key; SHA-256 fingerprint, key size and SSHFP digests
  are derived from it.
- **Status** `pending`, `active` or `revoked`. Activating a key needs the `approve` permission, and
  approving a new key revokes the previous one of that type. A host in status `planned` or `staged`
  gets its first key of each type accepted automatically, so provisioning needs no manual step.
- **Immutable**: a recorded key cannot be changed to another key, host or endpoint. That is a new key
  and needs approval.
- **Mismatch**: a new key of a type that already has an active key. A server presents one key per
  type, so this means the key changed. The key page shows both keys and the last scan side by side.
  A key of a new type is just pending.
- **Bulk approve** from the key list, mismatches left out unless explicitly included. Quick filters:
  pending, mismatches, duplicates, active, revoked.
- **Hardware replaced / re-installed** on the host card: revokes the active keys and fetches the new
  ones.
- **Stacks and VIPs**: a virtual chassis answers SSH as one host, so its keys are recorded on the
  master; the stack name is added to the master's `known_hosts` entry and the members point to it.
  The virtual IP of an FHRP group (VRRP, HSRP, …) is listed with the keys of every member, so a
  failover raises no warning.

<img src="docs/images/host-keys.png" alt="Key list with quick filters and bulk approve">

### Fetching keys

- **Fetch** on the device or VM page (`fetch` permission): connects right away, reads the keys and
  compares them. Changes land in the NetBox changelog under the user. The API can do the same or
  queue a background job.
- **Verified**: a key counts only once the server has signed the key exchange with it, so a replayed
  public key (interception) is reported as `HOST KEY SIGNATURE INVALID` instead of a match.
- **Legacy devices**: the fetcher speaks just enough SSH to read the host key, also with servers a
  current `ssh-keyscan` can no longer talk to (older Cisco IOS with only `ssh-rsa`,
  `diffie-hellman-group14-sha1` or `group1-sha1`).
- **Algorithms**: banner, key exchange, host key algorithms, ciphers and MACs of every endpoint,
  rated with the algorithm database of ssh-audit (see [Algorithm policy](#algorithm-policy)).
- **Many hosts**: "Fetch these hosts" on the report lists queues one background job for the list,
  "Fetch selected" only the checked rows. With `rescan_interval_hours` set, a NetBox system job
  rescans all hosts in scope, those scanned longest ago first, `scan_workers` at a time (restart the
  rqworker after changing the interval). A waiting rescan that Redis lost (restarted without its data;
  NetBox then shows it as scheduled for ever) is ended as "Lost: ..." and scheduled again when the
  scan runs page is opened, on a metrics scrape and when the worker starts; an overdue one runs about
  two minutes later.
- **Scan** (menu): a host name or IP. The primary or OOB IP of a known host is fetched as usual;
  anything else is only reported (banner, PQ readiness, weak algorithms, keys and where NetBox has
  them) and nothing is stored.
- **Hosts NetBox cannot reach**: an Ansible playbook or a pasted `ssh-keyscan` output reports keys
  from outside, compared the same way (see [Hosts NetBox cannot reach](#hosts-netbox-cannot-reach)).
- OpenSSH 9.8 and newer briefly block a source that opens many connections without logging in
  (`PerSourcePenalties`); one fetch uses up to five.

<img src="docs/images/device-card.png" alt="Host key card on a device" width="545">

### Review

- **Report**: charts of key types, best key exchange offered and SSH software; each legend entry links
  to the matching keys or hosts, with a switch between devices and VMs. Sections for hosts without
  approved key (split by why: waiting for approval, not reachable, not scanned yet), stale keys, mismatches, weak keys (DSA, RSA below 2048 bits), duplicates, post-quantum
  readiness, weak algorithms and unreachable hosts. Unreachable is split into hosts with recorded keys
  (SSH ran there: down, firewall, wrong IP) and hosts never reached (no SSH: exclude them from the
  scope). Each section links to the full list in the key list or the regular NetBox device and VM
  tables, with their filters, CSV export and "Fetch selected".
- **Post-quantum readiness**: whether a host offers `mlkem768x25519-sha256` or
  `sntrup761x25519-sha512`. Without it, recorded sessions can be decrypted once large quantum
  computers exist (store now, decrypt later). This is about the key exchange: a host key is only
  needed at connection time.
- **Post-quantum host keys**: `ssh-mldsa44-ed25519` (OpenSSH 10.6 and newer) is fetched, verified,
  imported and exported to `known_hosts`. It has no SSHFP algorithm number yet, so the SSHFP export
  leaves it out. Verifying it needs `cryptography` 47 or newer, which NetBox 4.6 and 4.7 ship.
- **Duplicates**: the same key on several hosts. Intended for HA pairs and VIPs when marked as shared,
  otherwise usually a cloned VM image. The *Duplicates* page groups them by key, with "Mark as shared
  on all hosts" and "Approve as shared" in one step.
- **Scan runs** (menu): the schedule, the next and last rescan, and the latest rescans and bulk
  fetches with their totals. New keys, mismatches and revoked keys link to those keys, unreachable
  hosts, invalid signatures and failures to the hosts.
- **Journal**: a journal entry on the host for a new mismatching key, a revoked key presented again
  and an invalid signature, each once, from a fetch and from scan results reported from outside (which
  say who reported them; they carry no signature to check). Unreachable hosts and new keys get none:
  they would flood the journal, and new keys are in the changelog. `journal_entries: False` turns it
  off.

<img src="docs/images/scan-runs.png" alt="Scan runs">

<img src="docs/images/duplicates.png" alt="Duplicate keys">

### Import and export

- **`known_hosts` export** filtered by site, tenant, role or tag: host names, IPs or both,
  `[host]:port` for a NetBox service named `ssh` on another port, optional hashed host names,
  `@revoked` lines so ssh refuses revoked keys. `ETag` support for cheap polling.
- **SSHFP export** as a zone file snippet.
- **`known_hosts` import** for the migration from an existing tool. Each line is matched to a device
  or VM by name, DNS name or IP; when the IP and a name point to different hosts, the IP decides.
  Ambiguous lines and lines without a host in NetBox are listed, not imported, and show the gaps in
  the inventory. The preview shows what will happen, and keys already recorded are skipped, so the
  import can be repeated. Also via API and `manage.py import_known_hosts`.
- **REST API** for everything, including approve, revoke, fetch and the exports.

### Monitoring

- **Prometheus metrics** computed from the database at scrape time: keys by status and type, weak,
  mismatched, stale and duplicate keys, hosts without key, reachability, post-quantum readiness and
  the scheduled rescan. Optionally one series per problem host for alerting.
- **Alert rules** and a **Grafana dashboard** in `contrib/` (see [Metrics](#metrics)).

## Installation

```bash
pip install git+https://github.com/Bierchermuesli/netbox-ssh-fingerprint.git
```

```python
# configuration.py
PLUGINS = ['netbox_ssh_fingerprint']
PLUGINS_CONFIG = {
    'netbox_ssh_fingerprint': {
        'device_roles_include': ['router', 'switch', 'firewall', 'server'],
        'platforms_exclude': ['windows'],
    },
}
```

```bash
python manage.py migrate netbox_ssh_fingerprint
```

Fetching runs on the NetBox server (and on the worker for background jobs), which needs to reach the
SSH ports of the hosts.

## Settings

### Scope

Which hosts are expected to run SSH: they get the card, appear in the report, the metrics and "Fetch
these hosts", and are rescanned.

| Setting | Default | Meaning |
|---|---|---|
| `device_roles_include` | `[]` | Device role slugs that run SSH: card, report and scans. Empty means all. Hosts with keys always show their card. |
| `device_roles_exclude` | `[]` | Device role slugs left out, e.g. `['access-point']` to take everything else. |
| `vm_roles_include`, `vm_roles_exclude` | `[]` | The same for virtual machines. |
| `platforms_include`, `platforms_exclude` | `[]` | Platform slugs, for devices and VMs, e.g. exclude `['windows']`. |
| `manufacturers_include`, `manufacturers_exclude` | `[]` | Manufacturer slugs (of the device type), devices only. |
| `tags_exclude` | `[]` | Tag slugs: hosts with any of them are out of scope, e.g. `['no-ssh']`. Empty means off. |
| `statuses_exclude` | `['offline', 'inventory', 'decommissioning']` | Host statuses out of scope, devices and VMs. `[]` takes all. |

An empty include list means all. A role or platform includes its child roles or platforms. Exclude
always wins, so `device_roles_include: ['switch']` with `device_roles_exclude: ['soho-switch']` (a
child of `switch`) takes the managed switches only. A host without a role or platform is in scope
unless an include list for it is set. Hosts out of scope keep their card and their keys (a host may
come back, e.g. from offline), and a fetch through the API still works; their keys are left out of
the problem lists and their metrics (pending, mismatches, duplicates, stale, weak). Delete the keys of
a host that will never run SSH itself, e.g. an anycast or round-robin address modelled as a device. The old names `device_roles` and `vm_roles` stop NetBox at startup
with a hint to the new ones.

### Other settings

| Setting | Default | Meaning |
|---|---|---|
| `domain_suffixes` | `[]` | Extra name variants in `known_hosts`: `sw-01` plus `sw-01.<suffix>`. DNS names of the primary IPs are always included. |
| `known_hosts_include` | `both` | Default for `include`: `names`, `ips` or `both`. |
| `ssh_service_name` | `ssh` | A NetBox service with this name sets a non-standard SSH port. |
| `stale_days` | `30` | Active keys not seen by a scan for longer count as stale. |
| `fetch_timeout` | `5` | Seconds per connection, from connect to host key. Fetching one endpoint takes at most three times this. |
| `export_weak_keys` | `fallback` | Weak keys in the exports: `fallback` (only where nothing stronger exists), `all`, `none`. |
| `sshfp_fingerprint_types` | `[2]` | SSHFP fingerprint types: `1` SHA-1, `2` SHA-256. |
| `rescan_interval_hours` | `0` | Rescan all hosts in scope every so many hours; `0` = off. |
| `rescan_user` | `''` | NetBox user the rescan's changes are logged under; empty = not in the changelog. |
| `scan_workers` | `16` | Hosts scanned at the same time by the rescan and "Fetch these hosts". |
| `metrics_enabled` | `True` | `False` turns both metrics endpoints off (404). |
| `metrics_token` | `''` | If set, `/plugins/ssh-fingerprint/metrics/` needs `Authorization: Bearer <token>`. |
| `metrics_cache_seconds` | `60` | How long `/plugins/ssh-fingerprint/metrics/` reuses its numbers. |
| `metrics_host_problems` | `[]` | Problems to expose per host as `netbox_ssh_host_problem` (see [Metrics](#metrics)). Empty means off. |
| `auto_accept_statuses` | `['planned', 'staged']` | Host statuses whose first key of each type is accepted without approval. |
| `journal_entries` | `True` | Journal entries on the host for mismatches, revoked keys seen and invalid signatures. |

## Permissions

Standard NetBox object permissions on *Host key* (`view`, `add`, `change`, `delete`, with constraints
such as a site), plus two actions:

- `approve`: activate a key. Without it, new keys can only be saved as `pending`.
- `fetch`: start the fetch & verify job.

Constraints apply to these actions too, checked against each key: with `{"device__site": 3}` a user
approves, revokes, imports and fetches only keys of that site's devices. A fetch or a scan import that
would record keys outside the user's permission records nothing.

Give scanners and automation their own user and token, and people their own permissions.

What the status of the device or VM changes:

| Host status | New keys |
|---|---|
| `planned`, `staged` (`auto_accept_statuses`) | The first key of each type becomes active right away; the `add` permission is enough. A further or different key of a type that already has an active one is pending. |
| any other | Pending until someone with `approve` activates it. |

Other status changes do nothing to the keys: a decommissioned host keeps its keys until they are
revoked, and deleting a host deletes its keys.

## Exports

| UI | API |
|---|---|
| `/plugins/ssh-fingerprint/known-hosts/` | `/api/plugins/ssh-fingerprint/known-hosts/` |
| `/plugins/ssh-fingerprint/sshfp/` | `/api/plugins/ssh-fingerprint/sshfp/` |

Both take the host key filters (`site`, `tenant`, `role`, `host_tag`, `device_id`, …). `known-hosts`
also takes `include=both|names|ips`, `hashed=1`, `revoked=0` to leave out the `@revoked` lines and
`vips=0` to leave out the FHRP virtual IPs (both needed for Paramiko-based clients).

Weak keys (DSA, RSA below 2048 bit) are left out of both where the endpoint has a strong active key,
so clients use that one; where a weak key is the only one it stays, so the host remains verifiable
instead of being accepted on first use. `weak_keys=all` or `weak_keys=none` changes this per request,
`export_weak_keys` by default. Weak keys are not revoked: `@revoked` means compromised and makes ssh
refuse the key outright.

```bash
curl -s -H "Authorization: Token $TOKEN" \
  "https://netbox.example.net/api/plugins/ssh-fingerprint/known-hosts/?role=switch&site=bern" \
  > /etc/ssh/ssh_known_hosts.d/netbox
```

Migrating from an existing known_hosts file:

```bash
python manage.py import_known_hosts /path/to/known_hosts --user admin              # dry run
python manage.py import_known_hosts /path/to/known_hosts --user admin --status active --apply
```

How to use the file with OpenSSH, Ansible, Netmiko and Paramiko: [docs/clients.md](docs/clients.md).

## API

- `/api/plugins/ssh-fingerprint/host-keys/`: CRUD; `POST …/{id}/approve/`, `POST …/{id}/revoke/`;
  `POST …/approve/` with `{"ids": [...], "include_mismatches": false}` for many keys;
  `POST …/{id}/mark-shared/` and `POST …/{id}/approve-shared/` for the same key on several hosts
- `POST /api/plugins/ssh-fingerprint/import-known-hosts/` with `{"data": "...", "status": "pending",
  "dry_run": true}`; with `"mode": "scan"` the lines are scan results (see
  [Hosts NetBox cannot reach](#hosts-netbox-cannot-reach))
- `POST /api/plugins/ssh-fingerprint/fetch/` with `{"object_type": "dcim.device", "object_id": 1}`:
  fetches right away and returns the result; add `"background": true` to queue a job instead
- `GET /api/plugins/ssh-fingerprint/scans/?object_type=dcim.device&object_id=1`
- `GET /api/plugins/ssh-fingerprint/metrics/`: Prometheus metrics, see [Metrics](#metrics)

## Metrics

Prometheus metrics, computed from the database at scrape time, so every pod and process returns the
same numbers. NetBox's own `/metrics` is not used: in multi-process mode it ignores plugin collectors.
The metrics hold counts only, no host names, unless `metrics_host_problems` is set.

- `/plugins/ssh-fingerprint/metrics/`: all hosts, for scraping the pod directly (port 8080). Open like
  NetBox's `/metrics`, unless `metrics_token` is set; then send `Authorization: Bearer <token>`. Cached
  for `metrics_cache_seconds` (60).
- `/api/plugins/ssh-fingerprint/metrics/`: limited to what the API token's user may view
  (`view_hostkey` needed).

Scrape one target per pod or one through the service; the numbers are the same, so aggregate with
`max()`, not `sum()`. Every few minutes is enough:

```yaml
- job_name: netbox-ssh-fingerprint
  scrape_interval: 5m
  metrics_path: /plugins/ssh-fingerprint/metrics/
  static_configs: [{targets: ['netbox:8080']}]
```

<details>
<summary>All metrics</summary>

| Metric | |
|---|---|
| `netbox_ssh_host_keys{status,key_type,endpoint}` | host keys |
| `netbox_ssh_host_keys_weak` | active DSA and RSA < 2048 keys |
| `netbox_ssh_host_keys_mismatched` | pending keys that differ from the active key |
| `netbox_ssh_host_keys_stale`, `…_never_seen` | active keys not seen for `stale_days`, or never |
| `netbox_ssh_duplicate_keys` | keys on several hosts not marked as shared |
| `netbox_ssh_hosts_without_key{model}` | hosts with an address but no active (approved) key |
| `netbox_ssh_endpoints{reachable}` | scanned endpoints |
| `netbox_ssh_endpoints_pq_ready`, `…_weak_algorithms` | reachable endpoints with PQ key exchange, with weak algorithms |
| `netbox_ssh_endpoints_signature_invalid` | endpoints with an invalid host key signature at the last scan |
| `netbox_ssh_endpoints_without_scan` | endpoints with an active key but no successful scan |
| `netbox_ssh_host_problem{problem,device,host_id,model,site,endpoint}` | per host, only with `metrics_host_problems` |
| `netbox_ssh_rescan_last_completed_timestamp_seconds`, `…_duration_seconds`, `…_success`, `…_total{kind}` | the last scheduled rescan |
| `netbox_ssh_rescan_interval_seconds`, `netbox_ssh_rescan_next_run_timestamp_seconds` | the schedule, while rescans are on |

</details>

**Per host, for alerting:** `metrics_host_problems` lists the problems to expose per host, one series
per problem, host and endpoint (value: the number of keys). Hosts without a problem have no series, so
even 10'000 hosts stay a few series; a list of every host's state is what NetBox itself is for. The
host is in the label `device` (the device or VM name; `model` tells which), and only per-host series
carry it, so a scrape can keep or drop them by that label. Not `instance`, which Prometheus sets to
the scrape target. With per-host problems
set, the open endpoint shows host names: set `metrics_token`.

<details>
<summary>Problems and example</summary>

| Problem | |
|---|---|
| `mismatch` | a pending key differs from the active key of its type |
| `signature_invalid` | the host key signature was invalid at the last scan |
| `revoked_seen` | presented a revoked key at the last scan |
| `unreachable` | not reachable at the last scan, with host keys recorded (SSH ran there) |
| `pending` | a new key waits for approval (mismatches not included) |
| `weak_key` | an active DSA key or RSA key below 2048 bit |
| `duplicate` | a key also on other hosts, not marked as shared |
| `stale` | an active key not seen by a scan for `stale_days` |

```python
'metrics_host_problems': ['mismatch', 'signature_invalid', 'revoked_seen', 'unreachable'],
```

</details>

Alert rules are in [contrib/prometheus/netbox-ssh-fingerprint-rules.yaml](contrib/prometheus/netbox-ssh-fingerprint-rules.yaml):
metrics missing, rescan stopped, overdue or failed, and per host mismatch, invalid signature, revoked key seen
and unreachable; plus the same as fleet counts for setups without per-host problems.

A Grafana dashboard is in [contrib/grafana/netbox-ssh-fingerprint.json](contrib/grafana/netbox-ssh-fingerprint.json):
what needs action (mismatches, invalid signatures, pending, duplicates, weak keys, hosts without key,
and a table of the problem hosts when `metrics_host_problems` is set),
the fleet (post-quantum readiness, reachability, key types) and the scheduled rescan. Variables: the
Prometheus data source, the scrape `job`, and the NetBox URL, which the panels link to.

## Algorithm policy

Which algorithms count as weak and which key exchanges as post-quantum is generated from the
algorithm database of [ssh-audit](https://github.com/jtesta/ssh-audit) by `tools/update_policy.py`
into `netbox_ssh_fingerprint/policy_data.py` (currently ssh-audit 3.9.0). ssh-audit is used only to
generate that file; the plugin does not depend on it at runtime.

Weak means one of ssh-audit's failures for broken or outdated cryptography (SHA-1, MD5, 1024-bit
groups, Logjam, DES/3DES, RC4, Blowfish, CAST, no encryption, …), CBC mode or 64-bit MAC tags.
Deliberate deviation: ssh-audit fails the NIST P-curves (`ecdh-sha2-nistp*`) as possibly backdoored;
that is a matter of trust, not a known break, so they are not flagged here. Hybrid key exchanges with
ML-KEM or sntrup761 count as post-quantum, including the NIST P-curve variants.

<details>
<summary>References and keeping it current</summary>

References used to review the policy:

- [ssh-audit](https://github.com/jtesta/ssh-audit): algorithm database and hardening guides
- [OpenSSH release notes](https://www.openssh.com/releasenotes.html): defaults and removals, e.g.
  sntrup761x25519 default since 9.0, mlkem768x25519 default since 10.0, `ssh-rsa` signatures disabled
  since 8.8, DSA removed in 10.0
- [BSI TR-02102-4](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-4.html):
  German federal guideline for SSH algorithms, updated yearly
- [NIST IR 7966](https://csrc.nist.gov/publications/detail/nistir/7966/final): SSH access and key
  management in large environments (2015)

Keeping it current:

- CI runs `tests/test_policy_drift.py` against the pinned ssh-audit on every push and against the
  latest release every week. When ssh-audit changes, the weekly run fails: run
  `uvx --with ssh-audit python tools/update_policy.py`, review the diff, commit.
- The same weekly workflow runs the smoke test against the latest NetBox release.
- On every OpenSSH release and new BSI TR-02102-4 version, check the deviations above by hand.
- The plugin uses the Python libraries of NetBox, so it has no dependencies of its own to keep up to
  date; Dependabot updates the CI actions.

</details>

## Hosts NetBox cannot reach

Fetch needs NetBox to reach the SSH port. For segments it cannot reach, or air-gapped ones,
the keys come in from outside. Every way ends in the same comparison, so NetBox decides what a key
is, whoever saw it:

```mermaid
flowchart LR
  F["Fetch<br/>NetBox connects itself"] --> C
  A["Ansible playbook<br/>on a management host"] -->|scan results| C
  K["ssh-keyscan by hand<br/>one host or a whole subnet"] -->|scan results| C
  C{"compare with<br/>the keys in NetBox"}
  C -->|same key| S["confirmed:<br/>last seen updated"]
  C -->|new key| P["pending<br/>(accepted while planned/staged)"]
  C -->|differs from the active key| M["mismatch, pending"]
  P -->|approve| ACT["active"]
  M -->|approve| ACT
  I["known_hosts import<br/>migration from an old tool"] --> ACT
  ACT --> E["known_hosts and SSHFP export"]
```

1. **Fetch** from NetBox, as above.
2. **Ansible playbook** [`contrib/ansible/collect_host_keys.yml`](contrib/ansible/collect_host_keys.yml)
   on a management host that reaches the hosts, on its own schedule (cron, AWX, Semaphore). It runs
   `ssh-keyscan` per host, or reads the keys from the facts of Linux servers, and sends the lines as
   scan results. `ansible.builtin` only. The playbook never approves anything.

   ```bash
   NETBOX_URL=https://netbox.example.net NETBOX_TOKEN=... \
     ansible-playbook -i inventory contrib/ansible/collect_host_keys.yml -e target=switches
   ```

3. **ssh-keyscan by hand**: the card of a host without an active key shows the command for its
   addresses. A technician runs it where the host is reachable and pastes the output under
   *Import known_hosts → Scan results*. A whole subnet works the same way; addresses that have no
   host in NetBox are listed as gaps in the inventory:

   <img src="docs/images/host-card-keyscan.png" alt="Card of a host without key, with the ssh-keyscan command" width="545">

   ```bash
   for i in $(seq 1 254); do echo 192.0.2.$i; done | ssh-keyscan -T 3 -f - > scan.txt
   ```

4. **known_hosts import** for the migration: those keys were already trusted, so they can be
   imported as active.

Scan results go through the UI, the API (`"mode": "scan"`) or
`manage.py import_known_hosts --mode scan`. Note that a current `ssh-keyscan` cannot talk to some
legacy devices (only `ssh-rsa` or `diffie-hellman-group1-sha1`); NetBox's own fetch can.

*Last seen* is the last time any of these ways saw the key. A key confirmed once and never again
stays valid; *stale* in the report only says it was not confirmed recently (`stale_days`), not that
it is wrong.

## SSHFP and DNSSEC

OpenSSH trusts SSHFP records automatically (`VerifyHostKeyDNS yes`) only when the answer is DNSSEC
validated: the resolver sets the AD bit and the client trusts it (`options trust-ad` in
`resolv.conf`). Without DNSSEC, ssh shows "Matching host key fingerprint found in DNS" but still asks.
Internal zones can be signed internally with the trust anchor configured on the internal resolvers;
no public DNSSEC chain is needed. Until then, `known_hosts` does the work. Keys without an SSHFP
algorithm number (`ssh-mldsa44-ed25519`) are left out of the SSHFP export.

## Development

```bash
cd dev
docker compose up -d     # http://localhost:8014, admin / admin
docker compose exec netbox sh -c '/opt/netbox/venv/bin/python /opt/netbox/netbox/manage.py shell < /demo/smoke.py'
uvx --with ssh-audit pytest tests   # unit tests and policy check, no NetBox needed
```

The demo seeds about 60 hosts in the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`,
`203.0.113.0/24`, `2001:db8::/32`) with every report case, and four SSH containers of different
OpenSSH generations to fetch from: `lab-ssh-10` (ML-KEM), `lab-ssh-9` (sntrup761), `lab-ssh-8` (no
post-quantum, `ssh-rsa`) and `lab-ssh-7` (legacy). A fifth container, `ssh-pq` (Alpine edge,
`192.168.250.14`), has an `ssh-mldsa44-ed25519` host key; the smoke test fetches it directly.

## Not yet

- Writing SSHFP records to `netbox-plugin-dns`, RFC 2136 or other appliances
- Fetching through a jump host (SSH `direct-tcpip`) per site or VRF, for segments NetBox cannot reach
  directly
- CNAME aliases in `known_hosts`
- SSH host certificates (`@cert-authority`)
