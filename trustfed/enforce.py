"""Enforce the trusted zone on the host's own firewall.

Linux (Ubuntu, Kali, Mininet hosts, Docker containers): nftables.
Windows: Windows Defender Firewall through PowerShell (run the agent as Administrator).

Inbound traffic from untrusted hosts is blocked, except UDP to the agent port, so untrusted hosts
can keep reporting and earn trust back. Enabled by "enforce": true in the host's config.
"""
from __future__ import annotations

import os
import subprocess

RULE = "TrustFed-Untrusted"


def nft_ruleset(untrusted: list[str], agent_port: int) -> str:
    deny = ", ".join(sorted(h.split(":")[0] for h in untrusted))
    rules = [
        "table inet trustfed {",
        "  chain input {",
        "    type filter hook input priority 0; policy accept;",
        f"    udp dport {agent_port} accept",
    ]
    if deny:
        rules.append(f"    ip saddr {{ {deny} }} drop")
    rules += ["  }", "}"]
    return "\n".join(rules) + "\n"


def windows_script(untrusted: list[str], agent_port: int) -> str:
    """PowerShell that replaces the TrustFed block rules. Windows block rules override allow rules,
    so the agent port is kept open by leaving it out of the UDP rule's port ranges."""
    lines = [f"Remove-NetFirewallRule -DisplayName '{RULE}*' -ErrorAction SilentlyContinue"]
    deny = sorted(h.split(":")[0] for h in untrusted)
    if deny:
        addrs = ",".join(f"'{d}'" for d in deny)
        udp_ports = ",".join(f"'{r}'" for r in (
            ([f"1-{agent_port - 1}"] if agent_port > 1 else []) + ([f"{agent_port + 1}-65535"] if agent_port < 65535 else [])))
        lines += [
            f"New-NetFirewallRule -DisplayName '{RULE}-TCP' -Direction Inbound -Action Block "
            f"-Protocol TCP -RemoteAddress {addrs} | Out-Null",
            f"New-NetFirewallRule -DisplayName '{RULE}-UDP' -Direction Inbound -Action Block "
            f"-Protocol UDP -LocalPort {udp_ports} -RemoteAddress {addrs} | Out-Null",
            f"New-NetFirewallRule -DisplayName '{RULE}-ICMP' -Direction Inbound -Action Block "
            f"-Protocol ICMPv4 -RemoteAddress {addrs} | Out-Null",
        ]
    return "; ".join(lines)


def apply(untrusted: list[str], agent_port: int) -> bool:
    try:
        if os.name == "nt":
            subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                            windows_script(untrusted, agent_port)], check=True, capture_output=True)
        else:
            # declaring then deleting the table makes the script idempotent on the first run too
            script = "table inet trustfed\ndelete table inet trustfed\n" + nft_ruleset(untrusted, agent_port)
            subprocess.run(["nft", "-f", "-"], input=script.encode(), check=True, capture_output=True)
        return True
    except (OSError, subprocess.CalledProcessError):
        return False
