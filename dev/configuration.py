PLUGINS = ["netbox_ssh_fingerprint"]
PLUGINS_CONFIG = {
    "netbox_ssh_fingerprint": {
        # Access points, patch panels and the like never run SSH
        "device_roles_include": ["router", "switch", "firewall", "server", "console-server"],
        # Servers without SSH
        "platforms_exclude": ["windows"],
        # Hosts tagged no-ssh are left out
        "tags_exclude": ["no-ssh"],
        "domain_suffixes": [],
        # Per-host problem series for the contrib dashboard and alert rules
        "metrics_host_problems": ["mismatch", "signature_invalid", "revoked_seen", "unreachable", "duplicate"],
    },
}
