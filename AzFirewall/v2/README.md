# Azure Firewall Rule Checker — v2

Check which **Network** or **Application** rules in an Azure Firewall match a given set of criteria (source IP, destination IP/FQDN, port, protocol). Useful for troubleshooting connectivity without manually inspecting hundreds of rules.

Two implementations are provided:

| Script | Language | Data Source | Platforms |
|--------|----------|-------------|-----------|
| `az-firewall-rule-checker.ps1` | PowerShell 7.2+ | Az PowerShell module | Windows, Linux, macOS |
| `az-firewall-rule-checker.py` | Python 3.8+ | Azure CLI (`az`) | Windows, Linux, macOS |

Both support three input modes:

| Mode | Description |
|------|-------------|
| **Classic Firewall** | Live `Get-AzFirewall` object or `az network firewall show` |
| **Firewall JSON** | Exported JSON file from a classic Azure Firewall |
| **Firewall Policy** | Live `Get-AzFirewallPolicy` object or `az network firewall policy show` |

---

## Table of Contents

- [Prerequisites](#prerequisites)
- [Parameters](#parameters)
  - [PowerShell Script](#powershell-parameters)
  - [Python Script](#python-parameters)
- [Usage — PowerShell Script](#usage--powershell-script)
  - [Classic Firewall — Network Rules](#ps-classic-firewall--network-rules)
  - [Classic Firewall — Application Rules](#ps-classic-firewall--application-rules)
  - [Firewall JSON — Network Rules](#ps-firewall-json--network-rules)
  - [Firewall JSON — Application Rules](#ps-firewall-json--application-rules)
  - [Firewall Policy — Network Rules](#ps-firewall-policy--network-rules)
  - [Firewall Policy — Application Rules](#ps-firewall-policy--application-rules)
- [Usage — Python / Az CLI Script](#usage--python--az-cli-script)
  - [Classic Firewall — Network Rules](#py-classic-firewall--network-rules)
  - [Classic Firewall — Application Rules](#py-classic-firewall--application-rules)
  - [Firewall JSON — Network Rules](#py-firewall-json--network-rules)
  - [Firewall JSON — Application Rules](#py-firewall-json--application-rules)
  - [Firewall Policy — Network Rules](#py-firewall-policy--network-rules)
  - [Firewall Policy — Application Rules](#py-firewall-policy--application-rules)
- [Sample Outputs](#sample-outputs)
- [Feature Comparison](#feature-comparison)
- [Supported Match Criteria](#supported-match-criteria)

---

## Prerequisites

### PowerShell Script (`az-firewall-rule-checker.ps1`)

- **PowerShell 7.2+** — [Install PowerShell](https://learn.microsoft.com/en-us/powershell/scripting/install/installing-powershell)
- **Az PowerShell module** — `Install-Module -Name Az -Scope CurrentUser`
- Authenticated to Azure: `Connect-AzAccount`

### Python Script (`az-firewall-rule-checker.py`)

- **Python 3.8+** — [Install Python](https://www.python.org/downloads/)
- **Azure CLI** — [Install Azure CLI](https://learn.microsoft.com/en-us/cli/azure/install-azure-cli)
- Authenticated to Azure: `az login`
- **No pip dependencies** — uses only the Python standard library

---

## Parameters

### PowerShell Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `-CollectionType` | Yes | — | `Network` or `Application` |
| `-Firewall` | No* | — | Use classic Azure Firewall mode |
| `-FirewallPolicy` | No* | — | Use Firewall Policy mode |
| `-FirewallJson` | No* | — | Use JSON file mode |
| `-Object` | Yes | — | Firewall object, Policy object, or JSON file path |
| `-SourceAddress` | No | `Any` | Source IP address or CIDR |
| `-DestinationAddress` | No | `Any` | Destination IP address or CIDR (Network rules) |
| `-DestinationUrl` | No | `Any` | Destination FQDN (Application rules & Policy network FQDN rules) |
| `-DestinationPort` | No | `Any` | Destination port number |
| `-Protocol` | No | `Any` | Protocol: TCP, UDP, ICMP, Any |

\* One of `-Firewall`, `-FirewallPolicy`, or `-FirewallJson` must be specified.

### Python Parameters

| Parameter | Required | Default | Description |
|-----------|----------|---------|-------------|
| `--collection-type` | Yes | — | `Network` or `Application` |
| `--firewall` | No* | — | Use classic Azure Firewall mode |
| `--firewall-policy` | No* | — | Use Firewall Policy mode |
| `--firewall-json` | No* | — | Use JSON file mode |
| `-n`, `--name` | Depends | — | Firewall or Policy resource name |
| `-g`, `--resource-group` | Depends | — | Resource group name |
| `--file` | Depends | — | JSON file path (only for `--firewall-json`) |
| `--source-address` | No | `Any` | Source IP address or CIDR |
| `--destination-address` | No | `Any` | Destination IP address or CIDR (Network rules) |
| `--destination-url` | No | `Any` | Destination FQDN (Application rules & Policy network FQDN rules) |
| `--destination-port` | No | `Any` | Destination port number |
| `--protocol` | No | `Any` | Protocol: TCP, UDP, ICMP, Any |

\* One of `--firewall`, `--firewall-policy`, or `--firewall-json` must be specified.

---

## Usage — PowerShell Script

### PS: Classic Firewall — Network Rules

Search for network rules matching a specific source and destination IP:

```powershell
$Azfw = Get-AzFirewall -Name 'MyFirewall' -ResourceGroupName 'MyRG'

.\az-firewall-rule-checker.ps1 -Firewall -CollectionType Network `
    -SourceAddress '10.10.10.5' `
    -DestinationAddress '131.107.255.255' `
    -Object $Azfw
```

With protocol and port filtering:

```powershell
.\az-firewall-rule-checker.ps1 -Firewall -CollectionType Network `
    -SourceAddress '10.10.10.5' `
    -DestinationAddress '131.107.255.255' `
    -Protocol 'TCP' `
    -DestinationPort '443' `
    -Object $Azfw
```

### PS: Classic Firewall — Application Rules

Search for application rules matching a destination FQDN:

```powershell
$Azfw = Get-AzFirewall -Name 'MyFirewall' -ResourceGroupName 'MyRG'

.\az-firewall-rule-checker.ps1 -Firewall -CollectionType Application `
    -DestinationUrl 'mystorage.blob.core.windows.net' `
    -Object $Azfw
```

With source address and protocol filtering:

```powershell
.\az-firewall-rule-checker.ps1 -Firewall -CollectionType Application `
    -SourceAddress '10.1.1.50' `
    -DestinationUrl 'mystorage.blob.core.windows.net' `
    -Protocol 'Https' `
    -DestinationPort '443' `
    -Object $Azfw
```

### PS: Firewall JSON — Network Rules

Search network rules from an exported JSON file:

```powershell
.\az-firewall-rule-checker.ps1 -FirewallJson -CollectionType Network `
    -SourceAddress '10.35.6.42' `
    -DestinationAddress '207.25.253.47' `
    -Object .\firewall-export.json
```

### PS: Firewall JSON — Application Rules

```powershell
.\az-firewall-rule-checker.ps1 -FirewallJson -CollectionType Application `
    -DestinationUrl 'myapp.azurewebsites.net' `
    -Object .\firewall-export.json
```

### PS: Firewall Policy — Network Rules

Search network rules from a Firewall Policy (automatically retrieves all Rule Collection Groups):

```powershell
$Policy = Get-AzFirewallPolicy -Name 'MyPolicy' -ResourceGroupName 'MyRG'

.\az-firewall-rule-checker.ps1 -FirewallPolicy -CollectionType Network `
    -SourceAddress '10.0.0.5' `
    -DestinationAddress '8.8.8.8' `
    -Protocol 'UDP' `
    -DestinationPort '53' `
    -Object $Policy
```

### PS: Firewall Policy — Application Rules

Search application rules from a Firewall Policy:

```powershell
$Policy = Get-AzFirewallPolicy -Name 'MyPolicy' -ResourceGroupName 'MyRG'

.\az-firewall-rule-checker.ps1 -FirewallPolicy -CollectionType Application `
    -DestinationUrl 'login.microsoftonline.com' `
    -Object $Policy
```

---

## Usage — Python / Az CLI Script

### PY: Classic Firewall — Network Rules

```bash
python3 az-firewall-rule-checker.py --firewall -n MyFirewall -g MyRG \
    --collection-type Network \
    --source-address 10.10.10.5 \
    --destination-address 131.107.255.255
```

With protocol and port:

```bash
python3 az-firewall-rule-checker.py --firewall -n MyFirewall -g MyRG \
    --collection-type Network \
    --source-address 10.10.10.5 \
    --destination-address 131.107.255.255 \
    --protocol TCP \
    --destination-port 443
```

### PY: Classic Firewall — Application Rules

```bash
python3 az-firewall-rule-checker.py --firewall -n MyFirewall -g MyRG \
    --collection-type Application \
    --destination-url "mystorage.blob.core.windows.net"
```

With source and protocol filtering:

```bash
python3 az-firewall-rule-checker.py --firewall -n MyFirewall -g MyRG \
    --collection-type Application \
    --source-address 10.1.1.50 \
    --destination-url "mystorage.blob.core.windows.net" \
    --protocol Https \
    --destination-port 443
```

### PY: Firewall JSON — Network Rules

```bash
python3 az-firewall-rule-checker.py --firewall-json --file ./firewall-export.json \
    --collection-type Network \
    --source-address 10.35.6.42 \
    --destination-address 207.25.253.47
```

### PY: Firewall JSON — Application Rules

```bash
python3 az-firewall-rule-checker.py --firewall-json --file ./firewall-export.json \
    --collection-type Application \
    --destination-url "myapp.azurewebsites.net"
```

### PY: Firewall Policy — Network Rules

```bash
python3 az-firewall-rule-checker.py --firewall-policy -n MyPolicy -g MyRG \
    --collection-type Network \
    --source-address 10.0.0.5 \
    --destination-address 8.8.8.8 \
    --protocol UDP \
    --destination-port 53
```

### PY: Firewall Policy — Application Rules

```bash
python3 az-firewall-rule-checker.py --firewall-policy -n MyPolicy -g MyRG \
    --collection-type Application \
    --destination-url "login.microsoftonline.com"
```

---

## Sample Outputs

### Classic Firewall — Network Rule Match

```
############################################################
Check-AzFirewallRules : Testing which rules match inputted parameters.

Matched Collections: 1

Collection Name: ALLOW-To-MSFTNCSI
Priority: 900
Action: Allow

Name                Description  Protocol  Source Addresses  Destination Addresses  Destination Ports
----                -----------  --------  ----------------  ---------------------  -----------------
OUT-MSFTNCSI-050                 Any       10.0.0.0/8        131.107.255.255/32     *
OUT-MSFTNCSI-055                 Any       10.0.0.0/8        131.107.0.0/16         *

############################################################
```

### Classic Firewall — Application Rule Match

```
############################################################
Check-AzFirewallRules : Testing which rules match inputted parameters.

Matched Application Collections: 1

Collection Name: ALLOW-STORAGE-TRAFFIC
Priority: 10000
Action: Allow

Name           Description  Protocol  Port  Source Addresses                                      Target FQDNs
----           -----------  --------  ----  ----------------                                      ------------
Storage-Https               Https     443   10.1.1.0/24, 10.1.2.0/24, 10.1.3.0/24, 10.1.4.0/24  *.blob.core.windows.net

############################################################
```

### Firewall Policy — Network Rule Match

```
############################################################
Check-AzFirewallRules : Testing which rules match inputted parameters.

Mode: Firewall Policy

Found 2 Rule Collection Group(s)

Matched Collections: 1

Rule Collection Group: DefaultNetworkRuleCollectionGroup
Collection Name: ALLOW-DNS
Priority: 200
Action: Allow

Name       Description  Protocol  Source Addresses  Destination Addresses  Destination Ports  Destination FQDNs
----       -----------  --------  ----------------  ---------------------  -----------------  -----------------
DNS-OUT                 UDP       10.0.0.0/8        8.8.8.8, 8.8.4.4      53

############################################################
```

### Firewall Policy — Application Rule Match

```
############################################################
Check-AzFirewallRules : Testing which rules match inputted parameters.

Mode: Firewall Policy

Found 2 Rule Collection Group(s)

Matched Application Collections: 1

Rule Collection Group: DefaultApplicationRuleCollectionGroup
Collection Name: ALLOW-AZURE-SERVICES
Priority: 500
Action: Allow

Name          Description  Protocol  Port  Source Addresses  Target FQDNs                  Web Categories  Target URLs
----          -----------  --------  ----  ----------------  ------------                  --------------  -----------
AAD-Login                  Https     443   10.0.0.0/8        login.microsoftonline.com

############################################################
```

### No Matches Found

```
############################################################
Check-AzFirewallRules : Testing which rules match inputted parameters.

No Matched Rules

############################################################
```

---

## Feature Comparison

| Feature | PowerShell (v2) | Python (CLI) |
|---------|----------------|--------------|
| Classic Firewall — Network rules | Yes | Yes |
| Classic Firewall — Application rules | Yes | Yes |
| Firewall JSON — Network rules | Yes | Yes |
| Firewall JSON — Application rules | Yes | Yes |
| Firewall Policy — Network rules | Yes | Yes |
| Firewall Policy — Application rules | Yes | Yes |
| IpGroup resolution | Yes (via `Get-AzIpGroup`) | Yes (via `az network ip-group show`) |
| IpGroup caching | Yes | Yes |
| DestinationFqdns on network rules | Yes | Yes |
| WebCategories display | Yes | Yes |
| TargetUrls matching | Yes | Yes |
| Rule Collection Group name in output | Yes (Policy mode) | Yes (Policy mode) |
| CIDR / subnet matching | Manual binary math | Python `ipaddress` module |
| Wildcard FQDN matching | Regex conversion | `fnmatch` (glob) |
| Cross-platform | Windows, Linux, macOS | Windows, Linux, macOS |

---

## Supported Match Criteria

The following criteria can be used to filter rules. All criteria default to `Any` (match everything).

| Criteria | Network Rules | Application Rules | Description |
|----------|:---:|:---:|-------------|
| Source Address | Yes | Yes | IP or CIDR — checked against `sourceAddresses` and resolved `sourceIpGroups` |
| Destination Address | Yes | — | IP or CIDR — checked against `destinationAddresses` and resolved `destinationIpGroups` |
| Destination URL/FQDN | Policy only* | Yes | FQDN pattern — checked against `targetFqdns`, `targetUrls`, and Policy network `destinationFqdns` |
| Protocol | Yes | Yes | TCP, UDP, ICMP, Any — checked against `protocols`/`ipProtocols` |
| Destination Port | Yes | Yes | Port number — checked against `destinationPorts` or application `protocols[].port` |

\* Classic firewall network rules do not have FQDN fields. Firewall Policy network rules support `destinationFqdns`.

### Wildcard / Default Values

These values are treated as "match anything":
- `Any` (default for all parameters)
- `*`
- `0.0.0.0`
- `0.0.0.0/0`
