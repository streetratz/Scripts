#!/usr/bin/env python3
"""
az-firewall-rule-checker.py

Tests which Network or Application rules match a provided set of criteria.
Supports Azure Firewall (classic), Azure Firewall Policy, and JSON exports.
Uses Azure CLI (az) for data retrieval — no pip dependencies required.

Cross-platform compatible: Windows, Linux, and macOS.
Requires: Python 3.8+, Azure CLI (az) installed and authenticated.

Author: Johnfern
Version: 2.0
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import subprocess
import sys
from typing import Any, Dict, List, Optional, Tuple


# ─────────────────────────────────────────────────────────────────────────────
# Colour helpers (ANSI — works on modern terminals across all platforms)
# ─────────────────────────────────────────────────────────────────────────────

GREEN = "\033[92m"
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"


def cprint(msg: str, colour: str = RESET) -> None:
    """Print with optional ANSI colour."""
    print(f"{colour}{msg}{RESET}")


# ─────────────────────────────────────────────────────────────────────────────
# Azure CLI wrapper
# ─────────────────────────────────────────────────────────────────────────────

def run_az_cli(args: List[str]) -> Any:
    """Run an az CLI command and return parsed JSON output."""
    cmd = ["az"] + args + ["--output", "json"]
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            check=True,
        )
        return json.loads(result.stdout) if result.stdout.strip() else None
    except FileNotFoundError:
        print("ERROR: Azure CLI (az) is not installed or not found in PATH.", file=sys.stderr)
        sys.exit(1)
    except subprocess.CalledProcessError as e:
        print(f"ERROR: az CLI command failed:\n  {' '.join(cmd)}\n  {e.stderr.strip()}", file=sys.stderr)
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"ERROR: Failed to parse az CLI JSON output: {e}", file=sys.stderr)
        sys.exit(1)


# ─────────────────────────────────────────────────────────────────────────────
# IP / Network helpers  (stdlib ipaddress module replaces manual CIDR math)
# ─────────────────────────────────────────────────────────────────────────────

def parse_network(addr: str) -> Optional[ipaddress.IPv4Network]:
    """Parse an IP or CIDR string into an IPv4Network. Returns None on failure."""
    try:
        addr = addr.strip()
        if "/" not in addr:
            addr += "/32"
        return ipaddress.IPv4Network(addr, strict=False)
    except (ValueError, TypeError):
        return None


def is_address_in_range(compare_to: str, compare_with: str) -> bool:
    """Check if compare_with network is a subset of compare_to network."""
    net_to = parse_network(compare_to)
    net_with = parse_network(compare_with)
    if net_to is None or net_with is None:
        return False
    return net_with.subnet_of(net_to)


def normalise_wildcard(value: str) -> str:
    """Normalise *, 0.0.0.0, 0.0.0.0/0 to 'Any'."""
    if value in ("*", "0.0.0.0", "0.0.0.0/0"):
        return "Any"
    return value


def is_any(value: str) -> bool:
    return normalise_wildcard(value).lower() == "any"


# ─────────────────────────────────────────────────────────────────────────────
# Port helpers
# ─────────────────────────────────────────────────────────────────────────────

def expand_ports(port_specs: List[str]) -> List[int]:
    """Expand port specs like ['80', '100-110', '443'] into a flat list of ints."""
    ports: List[int] = []
    for spec in port_specs:
        spec = str(spec).strip()
        if spec == "*" or spec.lower() == "any":
            return []  # wildcard means all ports — caller treats empty as Any
        if "-" in spec:
            parts = spec.split("-")
            lo, hi = int(parts[0]), int(parts[1])
            ports.extend(range(lo, hi + 1))
        else:
            ports.append(int(spec))
    return ports


def match_port(rule_ports: List[str], user_port: str) -> bool:
    """Check if user_port is in the rule's port list."""
    if is_any(user_port):
        return True
    for p in rule_ports:
        if normalise_wildcard(str(p)) == "Any":
            return True
    expanded = expand_ports(rule_ports)
    if not expanded:
        return True  # wildcard
    try:
        return int(user_port) in expanded
    except (ValueError, TypeError):
        return False


# ─────────────────────────────────────────────────────────────────────────────
# FQDN / URL matching
# ─────────────────────────────────────────────────────────────────────────────

def match_fqdn(rule_fqdn: str, user_url: str) -> bool:
    """Match a rule FQDN pattern (possibly with wildcard *) against user URL."""
    if is_any(rule_fqdn) or is_any(user_url):
        return True

    # Check if both are IPs
    rule_net = parse_network(rule_fqdn)
    user_net = parse_network(user_url)
    if rule_net is not None and user_net is not None:
        return is_address_in_range(rule_fqdn, user_url)

    # FQDN wildcard matching: *.blob.core.windows.net
    import fnmatch
    return fnmatch.fnmatch(user_url.lower(), rule_fqdn.lower())


# ─────────────────────────────────────────────────────────────────────────────
# IpGroup resolution (with caching)
# ─────────────────────────────────────────────────────────────────────────────

_ipgroup_cache: Dict[str, List[str]] = {}


def resolve_ip_group(resource_id: str) -> List[str]:
    """Resolve an IpGroup resource ID to its IP addresses via az CLI."""
    if resource_id in _ipgroup_cache:
        return _ipgroup_cache[resource_id]

    parts = resource_id.strip("/").split("/")
    try:
        rg_idx = parts.index("resourceGroups") + 1
        name_idx = parts.index("ipGroups") + 1
        rg = parts[rg_idx]
        name = parts[name_idx]
    except (ValueError, IndexError):
        print(f"  WARNING: Could not parse IpGroup resource ID: {resource_id}", file=sys.stderr)
        return []

    result = run_az_cli(["network", "ip-group", "show", "-n", name, "-g", rg])
    addresses = result.get("ipAddresses", []) if result else []
    _ipgroup_cache[resource_id] = addresses
    return addresses


def get_effective_addresses(addresses: Optional[List[str]], ip_groups: Optional[List[str]]) -> List[str]:
    """Combine direct addresses with resolved IpGroup addresses."""
    effective: List[str] = []
    if addresses:
        effective.extend(addresses)
    if ip_groups:
        for gid in ip_groups:
            effective.extend(resolve_ip_group(gid))
    return effective


# ─────────────────────────────────────────────────────────────────────────────
# Address matching helper
# ─────────────────────────────────────────────────────────────────────────────

def match_source_address(rule_sources: List[str], user_addr: str) -> bool:
    """Check if user address matches any of the rule's source addresses."""
    if is_any(user_addr):
        return True
    if not rule_sources:
        return True  # no source restriction
    for src in rule_sources:
        src = normalise_wildcard(src)
        if is_any(src):
            return True
        if is_address_in_range(src, user_addr):
            return True
    return False


def match_dest_address(rule_dests: List[str], user_addr: str) -> bool:
    """Check if user address matches any of the rule's destination addresses."""
    if is_any(user_addr):
        return True
    if not rule_dests:
        return True  # no destination restriction
    for dst in rule_dests:
        dst = normalise_wildcard(dst)
        if is_any(dst):
            return True
        if is_address_in_range(dst, user_addr):
            return True
    return False


def match_protocol(rule_protocols: List[str], user_protocol: str) -> bool:
    """Check if user protocol matches the rule's protocol list."""
    if is_any(user_protocol):
        return True
    if not rule_protocols:
        return True
    for prot in rule_protocols:
        prot = normalise_wildcard(prot)
        if is_any(prot):
            return True
        if prot.lower() == user_protocol.lower():
            return True
    return False


# ─────────────────────────────────────────────────────────────────────────────
# Data retrieval
# ─────────────────────────────────────────────────────────────────────────────

def get_firewall(name: str, resource_group: str) -> dict:
    """Retrieve classic Azure Firewall via az CLI."""
    return run_az_cli(["network", "firewall", "show", "-n", name, "-g", resource_group])


def get_firewall_from_json(file_path: str) -> dict:
    """Load firewall data from a JSON file."""
    try:
        with open(file_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"ERROR: Failed to read JSON file '{file_path}': {e}", file=sys.stderr)
        sys.exit(1)


def get_firewall_policy(name: str, resource_group: str) -> dict:
    """Retrieve Azure Firewall Policy via az CLI."""
    return run_az_cli(["network", "firewall", "policy", "show", "-n", name, "-g", resource_group])


def get_policy_rule_collection_groups(policy_name: str, resource_group: str) -> List[dict]:
    """Retrieve all Rule Collection Groups for a Firewall Policy via az CLI."""
    rcg_list = run_az_cli([
        "network", "firewall", "policy", "rule-collection-group", "list",
        "--policy-name", policy_name, "-g", resource_group
    ])
    return rcg_list if rcg_list else []


# ─────────────────────────────────────────────────────────────────────────────
# Output formatting
# ─────────────────────────────────────────────────────────────────────────────

def print_table(rows: List[Dict[str, str]], columns: List[Tuple[str, str]]) -> None:
    """Print a list of dicts as a formatted table.
    columns: list of (header, dict_key) tuples.
    """
    if not rows:
        return

    # Calculate column widths
    widths: Dict[str, int] = {}
    for header, key in columns:
        max_data = max((len(str(row.get(key, ""))) for row in rows), default=0)
        widths[key] = max(len(header), min(max_data, 60))

    # Header
    header_line = "  ".join(h.ljust(widths[k]) for h, k in columns)
    separator = "  ".join("-" * widths[k] for _, k in columns)
    print(header_line)
    print(separator)

    # Rows
    for row in rows:
        line = "  ".join(str(row.get(k, "")).ljust(widths[k])[:60] for _, k in columns)
        print(line)
    print()


# ─────────────────────────────────────────────────────────────────────────────
# Classic Firewall — Network Rule matching
# ─────────────────────────────────────────────────────────────────────────────

def match_classic_network_rules(
    rule_collections: List[dict],
    user_src: str,
    user_dst: str,
    user_protocol: str,
    user_port: str,
) -> List[dict]:
    """Match network rules from a classic Azure Firewall."""
    results = []

    for rc in rule_collections:
        # Handle both live az CLI output and JSON export structures
        props = rc.get("properties", rc)
        rules = props.get("rules", [])
        matched = []

        for rule in rules:
            src_ok = match_source_address(rule.get("sourceAddresses", []), user_src)
            dst_ok = match_dest_address(rule.get("destinationAddresses", []), user_dst)
            prot_ok = match_protocol(rule.get("protocols", []), user_protocol)
            port_ok = match_port(rule.get("destinationPorts", []), user_port)

            if src_ok and dst_ok and prot_ok and port_ok:
                matched.append(rule)

        if matched:
            results.append({
                "collectionName": rc.get("name", props.get("name", "Unknown")),
                "priority": props.get("priority", rc.get("priority", "N/A")),
                "action": (props.get("action", rc.get("action", {})) or {}).get("type", "N/A"),
                "rules": matched,
            })

    return results


def display_classic_network_results(results: List[dict]) -> None:
    """Display matched classic network rules."""
    if not results:
        print("No Matched Rules")
        return

    print(f"Matched Collections: {len(results)}\n")
    for bag in results:
        print(f"Collection Name: {bag['collectionName']}")
        print(f"Priority: {bag['priority']}")
        print(f"Action: {bag['action']}")

        rows = []
        for r in bag["rules"]:
            rows.append({
                "name": r.get("name", ""),
                "description": r.get("description", ""),
                "protocols": ", ".join(r.get("protocols", [])),
                "sourceAddresses": ", ".join(r.get("sourceAddresses", [])),
                "destinationAddresses": ", ".join(r.get("destinationAddresses", [])),
                "destinationPorts": ", ".join(str(p) for p in r.get("destinationPorts", [])),
            })

        print_table(rows, [
            ("Name", "name"),
            ("Description", "description"),
            ("Protocol", "protocols"),
            ("Source Addresses", "sourceAddresses"),
            ("Destination Addresses", "destinationAddresses"),
            ("Destination Ports", "destinationPorts"),
        ])


# ─────────────────────────────────────────────────────────────────────────────
# Classic Firewall — Application Rule matching
# ─────────────────────────────────────────────────────────────────────────────

def match_classic_application_rules(
    rule_collections: List[dict],
    user_src: str,
    user_url: str,
    user_protocol: str,
    user_port: str,
) -> List[dict]:
    """Match application rules from a classic Azure Firewall."""
    results = []

    for rc in rule_collections:
        props = rc.get("properties", rc)
        rules = props.get("rules", [])
        matched = []

        for rule in rules:
            src_ok = match_source_address(rule.get("sourceAddresses", []), user_src)

            # Protocol from protocols[].protocolType
            rule_protocols = [p.get("protocolType", "") for p in rule.get("protocols", [])]
            prot_ok = match_protocol(rule_protocols, user_protocol)

            # Port from protocols[].port
            rule_ports = [str(p.get("port", "")) for p in rule.get("protocols", [])]
            port_ok = match_port(rule_ports, user_port)

            # FQDN
            fqdn_ok = False
            for fqdn in rule.get("targetFqdns", []):
                if match_fqdn(fqdn, user_url):
                    fqdn_ok = True
                    break
            if not rule.get("targetFqdns"):
                fqdn_ok = is_any(user_url)

            if src_ok and prot_ok and port_ok and fqdn_ok:
                matched.append(rule)

        if matched:
            results.append({
                "collectionName": rc.get("name", props.get("name", "Unknown")),
                "priority": props.get("priority", rc.get("priority", "N/A")),
                "action": (props.get("action", rc.get("action", {})) or {}).get("type", "N/A"),
                "rules": matched,
            })

    return results


def display_classic_application_results(results: List[dict]) -> None:
    """Display matched classic application rules."""
    if not results:
        print("No Matched Rules")
        return

    print(f"Matched Application Collections: {len(results)}\n")
    for bag in results:
        print(f"Collection Name: {bag['collectionName']}")
        print(f"Priority: {bag['priority']}")
        print(f"Action: {bag['action']}")

        rows = []
        for r in bag["rules"]:
            protocols = ", ".join(p.get("protocolType", "") for p in r.get("protocols", []))
            ports = ", ".join(str(p.get("port", "")) for p in r.get("protocols", []))
            rows.append({
                "name": r.get("name", ""),
                "description": r.get("description", ""),
                "protocols": protocols,
                "ports": ports,
                "sourceAddresses": ", ".join(r.get("sourceAddresses", [])),
                "targetFqdns": ", ".join(r.get("targetFqdns", [])),
            })

        print_table(rows, [
            ("Name", "name"),
            ("Description", "description"),
            ("Protocol", "protocols"),
            ("Port", "ports"),
            ("Source Addresses", "sourceAddresses"),
            ("Target FQDNs", "targetFqdns"),
        ])


# ─────────────────────────────────────────────────────────────────────────────
# Firewall Policy — Network Rule matching
# ─────────────────────────────────────────────────────────────────────────────

def match_policy_network_rules(
    rcgs: List[dict],
    user_src: str,
    user_dst: str,
    user_url: str,
    user_protocol: str,
    user_port: str,
) -> List[dict]:
    """Match network rules from a Firewall Policy."""
    results = []

    for rcg in rcgs:
        rcg_name = rcg.get("name", "Unknown")
        props = rcg.get("properties", rcg)
        rule_collections = props.get("ruleCollections", [])

        for rc in rule_collections:
            rc_type = rc.get("ruleCollectionType", "")
            if rc_type != "FirewallPolicyFilterRuleCollection":
                continue

            rules = rc.get("rules", [])
            network_rules = [r for r in rules if r.get("ruleType") == "NetworkRule"]
            if not network_rules:
                continue

            matched = []
            for rule in network_rules:
                # Effective addresses (direct + IpGroups)
                eff_src = get_effective_addresses(
                    rule.get("sourceAddresses"), rule.get("sourceIpGroups")
                )
                eff_dst = get_effective_addresses(
                    rule.get("destinationAddresses"), rule.get("destinationIpGroups")
                )

                src_ok = match_source_address(eff_src, user_src)
                dst_ok = match_dest_address(eff_dst, user_dst)

                # Protocol: Policy uses ipProtocols
                prot_ok = match_protocol(rule.get("ipProtocols", []), user_protocol)
                port_ok = match_port(rule.get("destinationPorts", []), user_port)

                # DestinationFqdns
                dest_fqdns = rule.get("destinationFqdns", [])
                if dest_fqdns:
                    fqdn_ok = any(match_fqdn(f, user_url) for f in dest_fqdns)
                else:
                    fqdn_ok = True  # no FQDN constraint

                if src_ok and dst_ok and prot_ok and port_ok and fqdn_ok:
                    matched.append(rule)

            if matched:
                results.append({
                    "rcgName": rcg_name,
                    "collectionName": rc.get("name", "Unknown"),
                    "priority": rc.get("priority", "N/A"),
                    "action": (rc.get("action", {}) or {}).get("type", "N/A"),
                    "rules": matched,
                })

    return results


def display_policy_network_results(results: List[dict]) -> None:
    """Display matched policy network rules."""
    if not results:
        print("No Matched Rules")
        return

    print(f"Matched Collections: {len(results)}\n")
    for bag in results:
        print(f"Rule Collection Group: {bag['rcgName']}")
        print(f"Collection Name: {bag['collectionName']}")
        print(f"Priority: {bag['priority']}")
        print(f"Action: {bag['action']}")

        rows = []
        for r in bag["rules"]:
            src_addrs = list(r.get("sourceAddresses", []))
            if r.get("sourceIpGroups"):
                src_addrs.extend(f"[IpGroup] {g.split('/')[-1]}" for g in r["sourceIpGroups"])
            dst_addrs = list(r.get("destinationAddresses", []))
            if r.get("destinationIpGroups"):
                dst_addrs.extend(f"[IpGroup] {g.split('/')[-1]}" for g in r["destinationIpGroups"])

            rows.append({
                "name": r.get("name", ""),
                "description": r.get("description", ""),
                "protocols": ", ".join(r.get("ipProtocols", [])),
                "sourceAddresses": ", ".join(src_addrs),
                "destinationAddresses": ", ".join(dst_addrs),
                "destinationPorts": ", ".join(str(p) for p in r.get("destinationPorts", [])),
                "destinationFqdns": ", ".join(r.get("destinationFqdns", [])),
            })

        print_table(rows, [
            ("Name", "name"),
            ("Description", "description"),
            ("Protocol", "protocols"),
            ("Source Addresses", "sourceAddresses"),
            ("Destination Addresses", "destinationAddresses"),
            ("Destination Ports", "destinationPorts"),
            ("Destination FQDNs", "destinationFqdns"),
        ])


# ─────────────────────────────────────────────────────────────────────────────
# Firewall Policy — Application Rule matching
# ─────────────────────────────────────────────────────────────────────────────

def match_policy_application_rules(
    rcgs: List[dict],
    user_src: str,
    user_url: str,
    user_protocol: str,
    user_port: str,
) -> List[dict]:
    """Match application rules from a Firewall Policy."""
    results = []

    for rcg in rcgs:
        rcg_name = rcg.get("name", "Unknown")
        props = rcg.get("properties", rcg)
        rule_collections = props.get("ruleCollections", [])

        for rc in rule_collections:
            rc_type = rc.get("ruleCollectionType", "")
            if rc_type != "FirewallPolicyFilterRuleCollection":
                continue

            rules = rc.get("rules", [])
            app_rules = [r for r in rules if r.get("ruleType") == "ApplicationRule"]
            if not app_rules:
                continue

            matched = []
            for rule in app_rules:
                eff_src = get_effective_addresses(
                    rule.get("sourceAddresses"), rule.get("sourceIpGroups")
                )
                src_ok = match_source_address(eff_src, user_src)

                # Protocol
                rule_protocols = [p.get("protocolType", "") for p in rule.get("protocols", [])]
                prot_ok = match_protocol(rule_protocols, user_protocol)

                # Port
                rule_ports = [str(p.get("port", "")) for p in rule.get("protocols", [])]
                port_ok = match_port(rule_ports, user_port)

                # FQDN / TargetUrls / WebCategories
                fqdn_matched = any(
                    match_fqdn(f, user_url) for f in rule.get("targetFqdns", [])
                ) if rule.get("targetFqdns") else False

                url_matched = False
                if rule.get("targetUrls"):
                    import fnmatch
                    url_matched = any(
                        fnmatch.fnmatch(user_url.lower(), u.lower())
                        for u in rule["targetUrls"]
                    )

                has_targets = bool(rule.get("targetFqdns")) or bool(rule.get("targetUrls"))
                if has_targets:
                    fqdn_ok = fqdn_matched or url_matched
                elif rule.get("webCategories"):
                    fqdn_ok = is_any(user_url)
                else:
                    fqdn_ok = True

                if src_ok and prot_ok and port_ok and fqdn_ok:
                    matched.append(rule)

            if matched:
                results.append({
                    "rcgName": rcg_name,
                    "collectionName": rc.get("name", "Unknown"),
                    "priority": rc.get("priority", "N/A"),
                    "action": (rc.get("action", {}) or {}).get("type", "N/A"),
                    "rules": matched,
                })

    return results


def display_policy_application_results(results: List[dict]) -> None:
    """Display matched policy application rules."""
    if not results:
        print("No Matched Rules")
        return

    print(f"Matched Application Collections: {len(results)}\n")
    for bag in results:
        print(f"Rule Collection Group: {bag['rcgName']}")
        print(f"Collection Name: {bag['collectionName']}")
        print(f"Priority: {bag['priority']}")
        print(f"Action: {bag['action']}")

        rows = []
        for r in bag["rules"]:
            src_addrs = list(r.get("sourceAddresses", []))
            if r.get("sourceIpGroups"):
                src_addrs.extend(f"[IpGroup] {g.split('/')[-1]}" for g in r["sourceIpGroups"])

            protocols = ", ".join(p.get("protocolType", "") for p in r.get("protocols", []))
            ports = ", ".join(str(p.get("port", "")) for p in r.get("protocols", []))

            rows.append({
                "name": r.get("name", ""),
                "description": r.get("description", ""),
                "protocols": protocols,
                "ports": ports,
                "sourceAddresses": ", ".join(src_addrs),
                "targetFqdns": ", ".join(r.get("targetFqdns", [])),
                "webCategories": ", ".join(r.get("webCategories", [])),
                "targetUrls": ", ".join(r.get("targetUrls", [])),
            })

        print_table(rows, [
            ("Name", "name"),
            ("Description", "description"),
            ("Protocol", "protocols"),
            ("Port", "ports"),
            ("Source Addresses", "sourceAddresses"),
            ("Target FQDNs", "targetFqdns"),
            ("Web Categories", "webCategories"),
            ("Target URLs", "targetUrls"),
        ])


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Check which Azure Firewall rules match a given set of criteria.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Classic Firewall — Network rules
  python3 az-firewall-rule-checker.py --firewall -n MyFW -g MyRG \\
      --collection-type Network --source-address 10.10.10.5 --destination-address 131.107.255.255

  # Classic Firewall — Application rules
  python3 az-firewall-rule-checker.py --firewall -n MyFW -g MyRG \\
      --collection-type Application --destination-url "mystorage.blob.core.windows.net"

  # Firewall Policy — Network rules
  python3 az-firewall-rule-checker.py --firewall-policy -n MyPolicy -g MyRG \\
      --collection-type Network --source-address 10.0.0.5 --destination-address 8.8.8.8

  # Firewall Policy — Application rules
  python3 az-firewall-rule-checker.py --firewall-policy -n MyPolicy -g MyRG \\
      --collection-type Application --destination-url "*.blob.core.windows.net"

  # From JSON file
  python3 az-firewall-rule-checker.py --firewall-json --file ./firewall-export.json \\
      --collection-type Network --source-address 10.10.10.5 --destination-address 131.107.255.255
        """,
    )

    # Mode (mutually exclusive)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--firewall", action="store_true",
                       help="Query a classic Azure Firewall (az network firewall show)")
    mode.add_argument("--firewall-policy", action="store_true",
                       help="Query an Azure Firewall Policy (az network firewall policy show)")
    mode.add_argument("--firewall-json", action="store_true",
                       help="Load firewall data from a JSON file export")

    # Resource identification
    parser.add_argument("-n", "--name", help="Firewall or Policy resource name (not needed with --firewall-json)")
    parser.add_argument("-g", "--resource-group", help="Resource group name (not needed with --firewall-json)")
    parser.add_argument("--file", help="Path to JSON file (only for --firewall-json)")

    # Collection type
    parser.add_argument("--collection-type", required=True, choices=["Network", "Application"],
                         help="Type of rule collection to check")

    # Match criteria
    parser.add_argument("--source-address", default="Any",
                         help="Source IP address or CIDR (default: Any)")
    parser.add_argument("--destination-address", default="Any",
                         help="Destination IP address or CIDR (default: Any)")
    parser.add_argument("--destination-port", default="Any",
                         help="Destination port number (default: Any)")
    parser.add_argument("--protocol", default="Any",
                         help="Protocol — TCP, UDP, ICMP, Any (default: Any)")
    parser.add_argument("--destination-url", default="Any",
                         help="Destination FQDN or URL for Application rules (default: Any)")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # Validate required args per mode
    if args.firewall or args.firewall_policy:
        if not args.name or not args.resource_group:
            parser.error("--name (-n) and --resource-group (-g) are required for --firewall / --firewall-policy modes")
    if args.firewall_json and not args.file:
        parser.error("--file is required for --firewall-json mode")

    cprint("############################################################", GREEN)
    cprint("Check-AzFirewallRules : Testing which rules match inputted parameters.\n", GREEN)

    if args.firewall:
        fw = get_firewall(args.name, args.resource_group)
        # az CLI returns properties at top level for az network firewall show
        net_collections = fw.get("networkRuleCollections", [])
        app_collections = fw.get("applicationRuleCollections", [])

        if args.collection_type == "Network":
            results = match_classic_network_rules(
                net_collections, args.source_address, args.destination_address,
                args.protocol, args.destination_port,
            )
            display_classic_network_results(results)
        else:
            results = match_classic_application_rules(
                app_collections, args.source_address, args.destination_url,
                args.protocol, args.destination_port,
            )
            display_classic_application_results(results)

    elif args.firewall_json:
        data = get_firewall_from_json(args.file)
        # JSON export may nest under "properties"
        props = data.get("properties", data)
        net_collections = props.get("networkRuleCollections", [])
        app_collections = props.get("applicationRuleCollections", [])

        if args.collection_type == "Network":
            results = match_classic_network_rules(
                net_collections, args.source_address, args.destination_address,
                args.protocol, args.destination_port,
            )
            display_classic_network_results(results)
        else:
            results = match_classic_application_rules(
                app_collections, args.source_address, args.destination_url,
                args.protocol, args.destination_port,
            )
            display_classic_application_results(results)

    elif args.firewall_policy:
        cprint("Mode: Firewall Policy\n", CYAN)
        rcgs = get_policy_rule_collection_groups(args.name, args.resource_group)
        if not rcgs:
            cprint("WARNING: No Rule Collection Groups found for the provided Firewall Policy.", YELLOW)
            return
        print(f"Found {len(rcgs)} Rule Collection Group(s)\n")

        if args.collection_type == "Network":
            results = match_policy_network_rules(
                rcgs, args.source_address, args.destination_address,
                args.destination_url, args.protocol, args.destination_port,
            )
            display_policy_network_results(results)
        else:
            results = match_policy_application_rules(
                rcgs, args.source_address, args.destination_url,
                args.protocol, args.destination_port,
            )
            display_policy_application_results(results)

    cprint("############################################################", GREEN)


if __name__ == "__main__":
    main()
