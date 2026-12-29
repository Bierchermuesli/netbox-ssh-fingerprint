from netbox.plugins import PluginConfig

__version__ = '0.1.0'


class SSHFingerprintConfig(PluginConfig):
    name = 'netbox_ssh_fingerprint'
    verbose_name = 'SSH Fingerprint'
    description = 'SSH host keys per device and VM, exported as known_hosts and SSHFP records'
    version = __version__
    author = 'Stefan Grosser'
    base_url = 'ssh-fingerprint'
    min_version = '4.6.5'
    default_settings = {
        # Role slugs of devices and VMs that run SSH (card, report, scans). Empty means all.
        # Hosts that already have keys always show their card.
        'device_roles_include': [],
        'device_roles_exclude': [],
        'vm_roles_include': [],
        'vm_roles_exclude': [],
        # Platform slugs, for devices and VMs (e.g. exclude windows)
        'platforms_include': [],
        'platforms_exclude': [],
        # Device manufacturer slugs (devices only), same rules as the roles
        'manufacturers_include': [],
        'manufacturers_exclude': [],
        # Hosts with any of these tags are out of scope, e.g. ['no-ssh']; empty means off
        'tags_exclude': [],
        # Host statuses out of scope (devices and VMs): not running, or not yet or no longer deployed
        'statuses_exclude': ['offline', 'inventory', 'decommissioning'],
        # Extra name variants in known_hosts: "sw-01" plus "sw-01.<suffix>" for each suffix
        'domain_suffixes': [],
        # What known_hosts lists per host by default: names, ips or both
        'known_hosts_include': 'both',
        # A NetBox service with this name on the host sets a non-standard SSH port
        'ssh_service_name': 'ssh',
        # Keys not seen by a scan for this many days count as stale
        'stale_days': 30,
        # Seconds per connection attempt when fetching keys
        'fetch_timeout': 5,
        # Weak active keys (DSA, RSA < 2048) in known_hosts and SSHFP: fallback = only where the endpoint
        # has no strong key, all, none. Overridden per request with ?weak_keys=
        'export_weak_keys': 'fallback',
        # SSHFP fingerprint types to export: 1 = SHA-1, 2 = SHA-256
        'sshfp_fingerprint_types': [2],
        # Rescan all hosts in scope every this many hours (a NetBox system job, scheduled when the
        # rqworker starts); 0 = off
        'rescan_interval_hours': 0,
        # NetBox user the changes of the scheduled rescan are logged under; empty = not in the changelog
        'rescan_user': '',
        # Hosts scanned at the same time by the rescan and the bulk fetch
        'scan_workers': 16,
        # Both metrics endpoints; False = 404
        'metrics_enabled': True,
        # /plugins/ssh-fingerprint/metrics/ (all hosts, counts only): open unless a token is set, then
        # "Authorization: Bearer <token>"; cached this many seconds
        'metrics_token': '',
        'metrics_cache_seconds': 60,
        # Per-host series netbox_ssh_host_problem{problem,device,...} for these problems, for alerting;
        # empty = off. Hosts without a problem have no series. See metrics.HOST_PROBLEMS.
        'metrics_host_problems': [],
        # Host statuses for which the first key of each type is accepted without approval
        'auto_accept_statuses': ['planned', 'staged'],
        # Journal entries on the host for a new mismatching key, a revoked key presented again and an
        # invalid signature, from a fetch and from scan results reported from outside
        'journal_entries': True,
    }


    def ready(self):
        super().ready()
        from django.conf import settings
        from .scope import check_settings
        check_settings(settings.PLUGINS_CONFIG.get('netbox_ssh_fingerprint', {}))
        from .jobs import register_rescan
        register_rescan()


config = SSHFingerprintConfig
