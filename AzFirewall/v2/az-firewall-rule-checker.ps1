#Requires -Version 7.2
#Requires -Modules Az.Network

<#
.SYNOPSIS
Tests which Network [OR] Application Rules match a provided set.
Supports Classic Azure Firewall, Firewall JSON exports, and Azure Firewall Policy objects.
Cross-platform compatible: Windows, Linux, and macOS (PowerShell 7.2+).

.DESCRIPTION
Script: az-firewall-rule-checker.ps1
Version: 2.0
Author: Johnfern

.INPUTS
From JSON: 
> .\az-firewall-rule-checker.ps1 -FirewallJson -CollectionType Network -SourceAddress 10.10.10.5 -DestinationAddress 131.107.255.255 -Object .\FirewallJSONFile.json

From Get-AzFirewall: 
> $Azfw = Get-AzFirewall -Name 'AzFw-Name' -ResourceGroupName 'AzFw-RG'
> .\az-firewall-rule-checker.ps1 -Firewall -CollectionType Network -SourceAddress 10.10.10.5 -DestinationAddress 131.107.255.255 -Object $Azfw

From Get-AzFirewallPolicy:
> $Policy = Get-AzFirewallPolicy -Name 'Policy-Name' -ResourceGroupName 'Policy-RG'
> .\az-firewall-rule-checker.ps1 -FirewallPolicy -CollectionType Network -SourceAddress 10.10.10.5 -DestinationAddress 131.107.255.255 -Object $Policy

.OUTPUTS
Collection Type: NETWORK

Matched Collections: 1
Rule Collection Group: DefaultNetworkRuleCollectionGroup
Collection Name: ALLOW-To-MSFTNCSI
Priority: 900
Action: Allow

Name                        Description Protocol Source Addresses Destination Addresses Destination Ports Destination FQDNs
----                        ----------- -------- ---------------- --------------------- ----------------- -----------------
OUT-MSFTNCSI-050                          Any    10.0.0.0/8       131.107.255.255/32    *
OUT-MSFTNCSI-055                          Any    10.0.0.0/8       131.107.0.0/16        *

Collection Type: APPLICATION

Matched Application Collections: 1
Rule Collection Group: DefaultApplicationRuleCollectionGroup
Collection Name: ALLOW-STORAGE-TRAFFIC
Priority: 10000
Action: Allow

Name          Description Protocol Port Source Addresses                                     Target FQDNs        Web Categories Target URLs
----          ----------- -------- ---- ----------------                                     ------------        -------------- -----------
Storage-Https              Https   443  {10.1.1.0/24, 10.1.2.0/24, 10.1.3.0/24, 10.1.4.0/24…} *.blob.core.windows.net

.EXAMPLE
From Firewall Policy Object:
PS> $Policy = Get-AzFirewallPolicy -Name 'MyPolicy' -ResourceGroupName 'MyRG'
PS> .\az-firewall-rule-checker.ps1 -FirewallPolicy -CollectionType Network -SourceAddress 10.10.10.5 -DestinationAddress 131.107.255.255 -Object $Policy

############################################################
Check-AzFirewallRules : Testing which rules match inputed parameters.

Matched Collections: 1
Rule Collection Group: DefaultNetworkRuleCollectionGroup
Collection Name: ALLOW-To-MSFTNCSI
Priority: 900
Action: Allow

Name                        Description Protocol Source Addresses Destination Addresses Destination Ports
----                        ----------- -------- ---------------- --------------------- -----------------
OUT-MSFTNCSI-050                          Any    10.0.0.0/8       131.107.255.255/32    *
OUT-MSFTNCSI-055                          Any    10.0.0.0/8       131.107.0.0/16        *

############################################################

.EXAMPLE
From Classic Firewall Object:
PS> $Azfw = Get-AzFirewall -Name 'AzFw-Name' -ResourceGroupName 'AzFw-RG'
PS> .\az-firewall-rule-checker.ps1 -Firewall -CollectionType Network -SourceAddress 10.10.10.5 -DestinationAddress 131.107.255.255 -Object $Azfw

.EXAMPLE
From Firewall JSON File:
PS> .\az-firewall-rule-checker.ps1 -FirewallJson -CollectionType Application -DestinationUrl 'mystorage.blob.core.windows.net' -Object .\testAzFwJSON.json

.EXAMPLE
From Firewall Policy Object (Application):
PS> $Policy = Get-AzFirewallPolicy -Name 'MyPolicy' -ResourceGroupName 'MyRG'
PS> .\az-firewall-rule-checker.ps1 -FirewallPolicy -CollectionType Application -DestinationUrl 'mystorage.blob.core.windows.net' -Object $Policy
############################################################
Check-AzFirewallRules : Testing which rules match inputed parameters.

Matched Application Collections: 1
Rule Collection Group: DefaultApplicationRuleCollectionGroup
Collection Name: ALLOW-STORAGE-TRAFFIC
Priority: 10000
Action: Allow

Name          Description Protocol Port Source Addresses                                     Target FQDNs
----          ----------- -------- ---- ----------------                                     ------------
Storage-Https              Https   443  {10.1.1.0/24, 10.1.2.0/24, 10.1.3.0/24, 10.1.4.0/24…} *.blob.core.windows.net

############################################################
#>
[CmdletBinding(DefaultParameterSetName = 'Firewall')]
PARAM (
    [Parameter (Mandatory = $True)]
    [Parameter(ParameterSetName = 'Firewall')]
    [Parameter(ParameterSetName = 'FirewallPolicy')]
    [Parameter(ParameterSetName = 'FirewallJSON')]
    [ValidateSet("Network","Application")]
    [string]$CollectionType,
    [Parameter (Mandatory = $False)]
    [string]$Protocol = 'Any',
    [Parameter (Mandatory = $False)]
    [string]$SourceAddress = 'Any',
    [Parameter (Mandatory = $False)]
    [string]$DestinationAddress = 'Any',
    [Parameter (Mandatory = $False)]
    [string]$DestinationPort = 'Any',
    [Parameter (Mandatory = $False)]
    [switch]$Firewall,
    [Parameter (Mandatory = $False)]
    [switch]$FirewallPolicy,
    [Parameter (Mandatory = $False)]
    [switch]$FirewallJson,
    [Parameter (Mandatory = $False)]
    [Object]$Object,
    [Parameter (Mandatory = $False)]
    [string]$DestinationUrl = 'Any'
)
# Set StrictMode
Set-StrictMode -Version latest

#region Helper Functions

# Ensure Provided IP is a CIDR
function ensureIpCIDR {
    PARAM($IP)
    try {
        if (!$IP.Contains('/'))
        {
            $IP = "$($IP)/32"
        }
        $IP
    }
    catch {
        Write-Debug ("ensureIpCIDR - IP: {0}, Error: {1}" -f $IP, $_.Exception.Message)
    }
}

# Convert CIDR to NetMask
function convertCidrToSubnetMask {
    PARAM ($CIDR)
    try {
        $CIDR_Bits = ('1' * $CIDR).PadRight(32, '0')
        $Octets = $CIDR_Bits -split '(.{8})' -ne ''
        $Mask = ($Octets | ForEach-Object -Process {[Convert]::ToInt32($_, 2) }) -join '.'
        $Mask
    }
    catch {
        Write-Debug ("ConvertCidrToSubnetMask - CIDR: {0}" -f $CIDR)
    }
}

# Get IP Range from CIDR
function getIpAddressRange {
    PARAM ($Range)
    try {
        $ip,$cidr=$Range.Split('/')
        $mask = convertCidrToSubnetMask -CIDR $cidr
        $IPBits = [int[]]$ip.Split('.')
        $MaskBits = [int[]]$Mask.Split('.')
        $NetworkIDBits = 0..3 | Foreach-Object { $IPBits[$_] -band $MaskBits[$_] }
        $BroadcastBits = 0..3 | Foreach-Object { $NetworkIDBits[$_] + ($MaskBits[$_] -bxor 255) }
        $NetworkID = $NetworkIDBits -join '.'
        $Broadcast = $BroadcastBits -join '.'
        $arr = @($NetworkID, $Broadcast)
        
        if($arr.Count -ne 2)
        {
            Write-Debug("Range:{0}" -f $Range)
            Write-Debug("A:{0}, B:{1}" -f $NetworkID, $Broadcast)
        }
        return $arr
    }
    catch {
        Write-Debug("GetIpAddressRange - Range: {0}" -f $Range)
    }
}    
   
# Convert IP to Binary
function convertIpToBinary {
    PARAM ($IpAddress)
    try {
        $bin = [system.net.ipaddress]::Parse($IpAddress).GetAddressBytes()
        [array]::Reverse($bin)
        $bin = [system.BitConverter]::ToUInt32($bin, 0)
        return $bin
    }
    catch {
        Write-Debug("ConvertIpToBinary - IpAddress: {0}" -f $IpAddress)
    }
}

# Check IP in Range
function isAddressInRange {
    PARAM ($CompareTo, $CompareWith)
    try {
        $rhs = ensureIpCIDR -IP $CompareTo
        $lhs = ensureIpCIDR -IP $CompareWith
    
        $rhsArr = getIpAddressRange -Range $rhs
        $rhsNetworkID = $rhsArr[0]
        $rhsBroadcast = $rhsArr[1]
    
        $lhsArr = getIpAddressRange -Range $lhs
        $lhsNetworkId = $lhsArr[0]
        $lhsBroadcast = $lhsArr[1]

        $rhsFrom = convertIpToBinary -IpAddress $rhsNetworkID
        $rhsTo = convertIpToBinary -IpAddress $rhsBroadcast
        $lhsFrom = convertIpToBinary -IpAddress $lhsNetworkId
        $lhsTo = convertIpToBinary -IpAddress $lhsBroadcast
    
        [bool]$testResults = if($lhsFrom -ge $rhsFrom -and $lhsTo -le $rhsTo){$true}else{$false}
        $testResults        
    }
    catch {
        Write-Debug ("CompareTo: {0}, CompareWith: {1}" -f $CompareTo, $CompareWith)
    }
}

# Expand Array of Ports: Changes 1,2,4-7,9 to 1,2,4,5,6,7,9
function buildArray {
    PARAM ($inputArray)
    try {
        $outputArray = [System.Collections.Generic.List[int]]::new()
        foreach($prt in $inputArray)
        {
            if($prt -match '-')
            {
                $x = $prt.Split('-') | Sort-Object;
                $i = [int32]$x[0]
                $j = [Int32]$x[1]
                while($i -le $j)
                {
                    $outputArray.Add($i)
                    $i++
                }
            }
            else{
                $outputArray.Add([int32]$prt)
            }
        }
        return $outputArray    
    }
    catch {
        Write-Debug ("buildArray - InputArray: $inputArray")
    }
}

# Convert Wildcard, 0.0.0.0, 0.0.0.0/0 to Any
function checkWildcard
{
    PARAM ($x)
    switch -regex ($x) {
        '^[*]+$' { $x = 'Any'; }
        '^0.0.0.0$' { $x = 'Any'; }
        '^0.0.0.0/0$' { $x = 'Any'; }
        Default {}
    }
    return $x
}

# Resolve IpGroup resource IDs to their IP address ranges
# Caches results to avoid redundant API calls
$script:IpGroupCache = @{}
function resolveIpGroup {
    PARAM ([string]$IpGroupResourceId)
    try {
        if ($script:IpGroupCache.ContainsKey($IpGroupResourceId)) {
            return $script:IpGroupCache[$IpGroupResourceId]
        }

        Write-Debug ("Resolving IpGroup: {0}" -f $IpGroupResourceId)
        # Parse the resource ID: /subscriptions/.../resourceGroups/.../providers/Microsoft.Network/ipGroups/<name>
        $parts = $IpGroupResourceId -split '/'
        $rgIndex = [array]::IndexOf($parts, 'resourceGroups') + 1
        $nameIndex = [array]::IndexOf($parts, 'ipGroups') + 1

        if ($rgIndex -le 0 -or $nameIndex -le 0) {
            Write-Debug ("Could not parse IpGroup resource ID: {0}" -f $IpGroupResourceId)
            return @()
        }

        $resourceGroupName = $parts[$rgIndex]
        $ipGroupName = $parts[$nameIndex]

        $ipGroup = Get-AzIpGroup -ResourceGroupName $resourceGroupName -Name $ipGroupName -ErrorAction Stop
        $addresses = @($ipGroup.IpAddresses)
        $script:IpGroupCache[$IpGroupResourceId] = $addresses
        Write-Debug ("Resolved IpGroup '{0}' to {1} addresses" -f $ipGroupName, $addresses.Count)
        return $addresses
    }
    catch {
        Write-Warning ("Failed to resolve IpGroup '{0}': {1}" -f $IpGroupResourceId, $_.Exception.Message)
        return @()
    }
}

# Build a combined list of addresses from SourceAddresses + resolved SourceIpGroups
function getEffectiveAddresses {
    PARAM (
        [array]$Addresses,
        [array]$IpGroups
    )
    $effective = [System.Collections.Generic.List[string]]::new()
    if ($Addresses) {
        foreach ($addr in $Addresses) { $effective.Add($addr) }
    }
    if ($IpGroups) {
        foreach ($groupId in $IpGroups) {
            $resolved = resolveIpGroup -IpGroupResourceId $groupId
            foreach ($addr in $resolved) { $effective.Add($addr) }
        }
    }
    return $effective
}

# Match FQDN or IP-based destination URL (shared logic for Application & Policy Network FQDN matching)
function matchDestinationUrl {
    PARAM (
        [string]$Fqdn,
        [string]$UserUrl
    )
    $ipRegex1 = '\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b$'
    $ipRegex2 = '\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(/([0-9]|[12][0-9]|3[0-2]))\b'

    if (($Fqdn -match $ipRegex1 -or $Fqdn -match $ipRegex2) -and ($UserUrl -match $ipRegex1 -or $UserUrl -match $ipRegex2))
    {
        Write-Debug ('IP: {0}' -f $Fqdn)
        $Fqdn = checkWildcard($Fqdn)
        if ($Fqdn -match 'Any' -or $UserUrl -match 'Any') { return $True }
        elseif (isAddressInRange -CompareTo $Fqdn -CompareWith $UserUrl) { return $True }
    }
    elseif (($Fqdn -notmatch $ipRegex1 -or $Fqdn -notmatch $ipRegex2) -and ($UserUrl -notmatch $ipRegex1 -or $UserUrl -notmatch $ipRegex2))
    {
        Write-Debug ('FQDN: {0}' -f $Fqdn)
        $fqdnRegEx = "^" + $Fqdn.replace('.','\.') + "$"
        if ($Fqdn -match 'Any' -or $UserUrl -match 'Any') { return $True }
        elseif ($UserUrl -match $fqdnRegEx) { return $True }
    }
    return $False
}

#endregion

#region Network Rules — Classic Firewall & JSON

# Main Network Rules Collection Function
function mainNetwork {
    PARAM($RuleSet)
    $responseBag = [System.Collections.Generic.List[object]]::new()
    foreach($s in $RuleSet)
    {
        if($Firewall)
        {
            $ruleCollection = @(matchNetworkRules -ruleBag $s.Rules)
            if($ruleCollection.Count -ge 1){
                $thisCollection = [PSCustomObject]@{
                        collectionName = $s.name
                        id = $s.id
                        priority = $s.priority
                        action = $s.action.type
                        rules = $ruleCollection
                    }
                $responseBag.Add($thisCollection)
            }
        }
        elseif($FirewallJson) {
            foreach($p in $s.properties)
            {
                $ruleCollection = @(matchNetworkRules -ruleBag $p.rules)
            }
            if($ruleCollection.Count -ge 1){
                $thisCollection = [PSCustomObject]@{
                        collectionName = $s.name
                        id = $s.id
                        priority = $p.priority
                        action = $p.action.type
                        rules = $ruleCollection
                    }
                $responseBag.Add($thisCollection)
            }
        }
    }

    if($responseBag.Count -ge 1)
    {
        Write-Host("Matched Collections: {0}`n" -f $responseBag.Count);
        foreach($bag in $responseBag)
        {
            Write-Host ("Collection Name: {0}" -f $bag.collectionName)
            Write-Host ("Priority: {0}" -f $bag.priority)
            Write-Host ("Action: {0}" -f $bag.action)
            $bag.rules | Format-Table @{L='Name';E={$_.name}},@{L='Description';E={$_.description}},@{L='Protocol';E={$_.protocols};A='Center';W=100},@{L='Source Addresses';E={$_.sourceAddresses}},@{L='Destination Addresses';E={$_.destinationAddresses}},@{L='Destination Ports';E={$_.destinationPorts}}
        }
    }
    else {
        Write-Host("No Matched Rules")
    }
}

# Match Network Rules Function (Classic Firewall / JSON)
function matchNetworkRules {
    PARAM($ruleBag)
    $matchedRules = [System.Collections.Generic.List[object]]::new()

    $SourceAddress = checkWildcard($SourceAddress)
    $DestinationAddress = checkWildcard($DestinationAddress)
    $Protocol = checkWildcard($Protocol)
    $DestinationPort = checkWildcard($DestinationPort)

    foreach ($rule in $ruleBag)
    {
        $protocolTest = $False;
        $srcAddressTest = $False;
        $dstAddressTest = $False;
        $dstPortTest = $False;

        # Check: Source Address
        foreach($src in $rule.sourceAddresses)
        {
            $src = checkWildcard($src)
            if($src -match 'Any' -or $SourceAddress -match 'Any')
            {
                $srcAddressTest = $True; break;
            }
            elseif (isAddressInRange -CompareTo $src -CompareWith $SourceAddress)
            {
                $srcAddressTest = $True; break;
            }
        }

        # Check: Destination Address
        foreach($dst in $rule.destinationAddresses)
        {
            $dst = checkWildcard($dst)
            if ($dst -match 'Any' -or $DestinationAddress -match 'Any')
            {
                $dstAddressTest = $True; break;
            }
            elseif(isAddressInRange -CompareTo $dst -CompareWith $DestinationAddress)
            {
                $dstAddressTest = $True; break;
            }
        }

        # Check: Protocol
        foreach($prot in $rule.protocols)
        {
            $prot = checkWildcard($prot)
            if ($prot -match 'Any' -or $Protocol -match 'Any')
            {
                $protocolTest = $True; break;
            }
            elseif($prot -match $Protocol)
            {
                $protocolTest = $True; break;
            }
        }

        # Check: Destination Port
        $dstPort = @($rule.destinationPorts)
        $dstPort = checkWildcard($dstPort)

        if ($dstPort -match 'Any' -or $DestinationPort -match 'Any') {
            $dstPortTest = $True
        }
        elseif($dstPort -ne 'Any')
        {
            $dstPortA = buildArray -inputArray $dstPort
            if($DestinationPort -in $dstPortA){$dstPortTest = $True}
        }

        if($srcAddressTest -and $dstAddressTest -and $protocolTest -and $dstPortTest)
        {
            $matchedRules.Add($rule)
        }
    }
    $matchedRules
}

#endregion

#region Application Rules — Classic Firewall & JSON

# Main Application Rules Collection Function
function mainApplication{
    PARAM($RuleSet)
    $responseBag = [System.Collections.Generic.List[object]]::new()
    foreach($s in $RuleSet)
    {
        if($Firewall) {
            $ruleCollection = @(matchApplicationRules -ruleBag $s.rules)
            if($ruleCollection.Count -ge 1){
                $thisCollection = [PSCustomObject]@{
                        collectionName = $s.name
                        id = $s.id
                        priority = $s.priority
                        action = $s.action.type
                        rules = $ruleCollection
                    }
                $responseBag.Add($thisCollection)
            }
        }
        elseif ($FirewallJson) {
            foreach($p in $s.properties)
            {
                $ruleCollection = @(matchApplicationRules -ruleBag $p.rules)
            }
            if($ruleCollection.Count -ge 1){
                $thisCollection = [PSCustomObject]@{
                        collectionName = $s.name
                        id = $s.id
                        priority = $p.priority
                        action = $p.action.type
                        rules = $ruleCollection
                    }
                $responseBag.Add($thisCollection)
            }
        }
    }

    if($responseBag.Count -ge 1)
    {
        Write-Host("Matched Application Collections: {0}`n" -f $responseBag.Count);
        foreach($bag in $responseBag)
        {
            Write-Host ("Collection Name: {0}" -f $bag.collectionName)
            Write-Host ("Priority: {0}" -f $bag.priority)
            Write-Host ("Action: {0}" -f $bag.action)
            $bag.rules | Format-Table @{L='Name';E={$_.name}},@{L='Description';E={$_.description}},@{L='Protocol';E={$_.protocols.protocolType};A='Center';W=100},@{L='Port';E={$_.protocols.port};A='Center';W=100},@{L='Source Addresses';E={$_.sourceAddresses}},@{L='Target FQDNs';E={$_.targetFqdns}}
        }
    }
    else {
        Write-Host("No Matched Rules")
    }
}

# Match Application Rules Function (Classic Firewall / JSON)
function matchApplicationRules {
    PARAM($ruleBag)
    $matchedRules = [System.Collections.Generic.List[object]]::new()

    $SourceAddress = checkWildcard($SourceAddress)
    $Protocol = checkWildcard($Protocol)
    $DestinationPort = checkWildcard($DestinationPort)

    foreach ($rule in $ruleBag) {
        $srcAddressTest = $False;
        $protocolTest = $False;
        $dstPortTest = $False;
        $dstFqdnTest = $False;

        # Check: Source Address
        foreach($src in $rule.sourceAddresses)
        {
            $src = checkWildcard($src)
            if($src -match 'Any' -or $SourceAddress -match 'Any')
            {
                $srcAddressTest = $True; break;
            }
            elseif (isAddressInRange -CompareTo $src -CompareWith $SourceAddress)
            {
                $srcAddressTest = $True; break;
            }
        }

        # Check: Protocol
        foreach($prot in $rule.protocols.protocolType)
        {
            $prot = checkWildcard($prot)
            if ($prot -match 'Any' -or $Protocol -match 'Any')
            {
                $protocolTest = $True; break;
            }
            elseif($prot -match $Protocol)
            {
                $protocolTest = $True; break;
            }
        }

        # Check: Destination FQDN
        foreach($fqdn in $rule.targetFqdns)
        {
            if (matchDestinationUrl -Fqdn $fqdn -UserUrl $DestinationUrl) {
                $dstFqdnTest = $True; break;
            }
        }

        # Check: Destination Port
        $dstPort = @($rule.protocols.port)
        $dstPort = checkWildcard($dstPort)

        if ($dstPort -match 'Any' -or $DestinationPort -match 'Any') {
            $dstPortTest = $True
        }
        elseif($dstPort -ne 'Any')
        {
            $dstPortA = buildArray -inputArray $dstPort
            if($DestinationPort -in $dstPortA){$dstPortTest = $True}
        }

        Write-Debug ("SRC: {0}, Protocol: {1}, Port: {2}, FQDN: {3}" -f $srcAddressTest, $protocolTest, $dstPortTest, $dstFqdnTest)

        if($srcAddressTest -and $protocolTest -and $dstPortTest -and $dstFqdnTest)
        {
            $matchedRules.Add($rule)
        }
    }
    $matchedRules
}

#endregion

#region Firewall Policy Rules

# Retrieve all Rule Collection Groups from a Firewall Policy object
function getPolicyRuleCollectionGroups {
    PARAM ($PolicyObject)
    try {
        # Extract the policy name and resource group from the policy object
        $policyName = $PolicyObject.Name
        $policyResourceGroup = $PolicyObject.ResourceGroupName

        if (-not $policyName -or -not $policyResourceGroup) {
            # Try to parse from the Id if properties aren't directly available
            if ($PolicyObject.Id) {
                $parts = $PolicyObject.Id -split '/'
                $rgIndex = [array]::IndexOf($parts, 'resourceGroups') + 1
                $policyResourceGroup = $parts[$rgIndex]
                $policyName = $parts[-1]
            }
            else {
                Write-Error "Unable to determine Policy Name and Resource Group from the provided object."
                return @()
            }
        }

        Write-Debug ("Fetching Rule Collection Groups for Policy: {0} in RG: {1}" -f $policyName, $policyResourceGroup)

        # Get all Rule Collection Groups for this policy
        $rcgs = Get-AzFirewallPolicyRuleCollectionGroup -AzureFirewallPolicyName $policyName -ResourceGroupName $policyResourceGroup -ErrorAction Stop
        return $rcgs
    }
    catch {
        Write-Error ("Failed to retrieve Rule Collection Groups: {0}" -f $_.Exception.Message)
        return @()
    }
}

# Main Policy Network Rules Function
function mainPolicyNetwork {
    PARAM($RuleCollectionGroups)
    $responseBag = [System.Collections.Generic.List[object]]::new()

    foreach ($rcg in $RuleCollectionGroups) {
        $rcgName = $rcg.Name
        Write-Debug ("Processing Rule Collection Group: {0}" -f $rcgName)

        foreach ($rc in $rcg.Properties.RuleCollections) {
            # Filter rule collections: only process FirewallPolicyFilterRuleCollection types
            if ($rc.RuleCollectionType -ne 'FirewallPolicyFilterRuleCollection') { continue }

            # Get only NetworkRule type rules from this collection
            $networkRules = @($rc.Rules | Where-Object { $_.RuleType -eq 'NetworkRule' })
            if ($networkRules.Count -eq 0) { continue }

            $ruleCollection = @(matchPolicyNetworkRules -ruleBag $networkRules)
            if ($ruleCollection.Count -ge 1) {
                $thisCollection = [PSCustomObject]@{
                    ruleCollectionGroupName = $rcgName
                    collectionName          = $rc.Name
                    priority                = $rc.Priority
                    action                  = $rc.Action.Type
                    rules                   = $ruleCollection
                }
                $responseBag.Add($thisCollection)
            }
        }
    }

    if ($responseBag.Count -ge 1) {
        Write-Host("Matched Collections: {0}`n" -f $responseBag.Count)
        foreach ($bag in $responseBag) {
            Write-Host ("Rule Collection Group: {0}" -f $bag.ruleCollectionGroupName)
            Write-Host ("Collection Name: {0}" -f $bag.collectionName)
            Write-Host ("Priority: {0}" -f $bag.priority)
            Write-Host ("Action: {0}" -f $bag.action)
            $bag.rules | Format-Table @{L='Name';E={$_.Name}},
                @{L='Description';E={$_.Description}},
                @{L='Protocol';E={$_.IpProtocols -join ', '};A='Center';W=100},
                @{L='Source Addresses';E={
                    $addrs = @()
                    if ($_.SourceAddresses) { $addrs += $_.SourceAddresses }
                    if ($_.SourceIpGroups) { $addrs += $_.SourceIpGroups | ForEach-Object { "[IpGroup] " + ($_ -split '/')[-1] } }
                    $addrs -join ', '
                }},
                @{L='Destination Addresses';E={
                    $addrs = @()
                    if ($_.DestinationAddresses) { $addrs += $_.DestinationAddresses }
                    if ($_.DestinationIpGroups) { $addrs += $_.DestinationIpGroups | ForEach-Object { "[IpGroup] " + ($_ -split '/')[-1] } }
                    $addrs -join ', '
                }},
                @{L='Destination Ports';E={$_.DestinationPorts -join ', '}},
                @{L='Destination FQDNs';E={$_.DestinationFqdns -join ', '}}
        }
    }
    else {
        Write-Host("No Matched Rules")
    }
}

# Match Policy Network Rules Function
# Policy network rules use .IpProtocols instead of .Protocols
# They also support SourceIpGroups, DestinationIpGroups, and DestinationFqdns
function matchPolicyNetworkRules {
    PARAM($ruleBag)
    $matchedRules = [System.Collections.Generic.List[object]]::new()

    $SourceAddress = checkWildcard($SourceAddress)
    $DestinationAddress = checkWildcard($DestinationAddress)
    $DestinationUrl = checkWildcard($DestinationUrl)
    $Protocol = checkWildcard($Protocol)
    $DestinationPort = checkWildcard($DestinationPort)

    foreach ($rule in $ruleBag) {
        $protocolTest = $False
        $srcAddressTest = $False
        $dstAddressTest = $False
        $dstPortTest = $False
        $dstFqdnTest = $False

        # Build effective source addresses (direct + resolved IpGroups)
        $effectiveSrcAddresses = getEffectiveAddresses -Addresses $rule.SourceAddresses -IpGroups $rule.SourceIpGroups

        # Check: Source Address
        foreach ($src in $effectiveSrcAddresses) {
            $src = checkWildcard($src)
            if ($src -match 'Any' -or $SourceAddress -match 'Any') {
                $srcAddressTest = $True; break
            }
            elseif (isAddressInRange -CompareTo $src -CompareWith $SourceAddress) {
                $srcAddressTest = $True; break
            }
        }
        # If no source addresses defined at all, treat as Any
        if ($effectiveSrcAddresses.Count -eq 0) { $srcAddressTest = $True }

        # Build effective destination addresses (direct + resolved IpGroups)
        $effectiveDstAddresses = getEffectiveAddresses -Addresses $rule.DestinationAddresses -IpGroups $rule.DestinationIpGroups

        # Check: Destination Address
        foreach ($dst in $effectiveDstAddresses) {
            $dst = checkWildcard($dst)
            if ($dst -match 'Any' -or $DestinationAddress -match 'Any') {
                $dstAddressTest = $True; break
            }
            elseif (isAddressInRange -CompareTo $dst -CompareWith $DestinationAddress) {
                $dstAddressTest = $True; break
            }
        }
        if ($effectiveDstAddresses.Count -eq 0) { $dstAddressTest = $True }

        # Check: Destination FQDNs (Policy network rules can have DestinationFqdns)
        if ($rule.DestinationFqdns -and $rule.DestinationFqdns.Count -gt 0) {
            foreach ($fqdn in $rule.DestinationFqdns) {
                if (matchDestinationUrl -Fqdn $fqdn -UserUrl $DestinationUrl) {
                    $dstFqdnTest = $True; break
                }
            }
            # If DestinationFqdns exist but none matched, and no destination addresses matched either,
            # the rule doesn't match
        }
        else {
            # No DestinationFqdns on this rule — skip FQDN check
            $dstFqdnTest = $True
        }

        # Check: Protocol (Policy uses IpProtocols instead of Protocols)
        foreach ($prot in $rule.IpProtocols) {
            $prot = checkWildcard($prot)
            if ($prot -match 'Any' -or $Protocol -match 'Any') {
                $protocolTest = $True; break
            }
            elseif ($prot -match $Protocol) {
                $protocolTest = $True; break
            }
        }

        # Check: Destination Port
        $dstPort = @($rule.DestinationPorts)
        $dstPort = checkWildcard($dstPort)

        if ($dstPort -match 'Any' -or $DestinationPort -match 'Any') {
            $dstPortTest = $True
        }
        elseif ($dstPort -ne 'Any') {
            $dstPortA = buildArray -inputArray $dstPort
            if ($DestinationPort -in $dstPortA) { $dstPortTest = $True }
        }

        Write-Debug ("Policy Network - SRC: {0}, DST: {1}, Protocol: {2}, Port: {3}, FQDN: {4}" -f $srcAddressTest, $dstAddressTest, $protocolTest, $dstPortTest, $dstFqdnTest)

        if ($srcAddressTest -and $dstAddressTest -and $protocolTest -and $dstPortTest -and $dstFqdnTest) {
            $matchedRules.Add($rule)
        }
    }
    $matchedRules
}

# Main Policy Application Rules Function
function mainPolicyApplication {
    PARAM($RuleCollectionGroups)
    $responseBag = [System.Collections.Generic.List[object]]::new()

    foreach ($rcg in $RuleCollectionGroups) {
        $rcgName = $rcg.Name
        Write-Debug ("Processing Rule Collection Group: {0}" -f $rcgName)

        foreach ($rc in $rcg.Properties.RuleCollections) {
            if ($rc.RuleCollectionType -ne 'FirewallPolicyFilterRuleCollection') { continue }

            # Get only ApplicationRule type rules from this collection
            $appRules = @($rc.Rules | Where-Object { $_.RuleType -eq 'ApplicationRule' })
            if ($appRules.Count -eq 0) { continue }

            $ruleCollection = @(matchPolicyApplicationRules -ruleBag $appRules)
            if ($ruleCollection.Count -ge 1) {
                $thisCollection = [PSCustomObject]@{
                    ruleCollectionGroupName = $rcgName
                    collectionName          = $rc.Name
                    priority                = $rc.Priority
                    action                  = $rc.Action.Type
                    rules                   = $ruleCollection
                }
                $responseBag.Add($thisCollection)
            }
        }
    }

    if ($responseBag.Count -ge 1) {
        Write-Host("Matched Application Collections: {0}`n" -f $responseBag.Count)
        foreach ($bag in $responseBag) {
            Write-Host ("Rule Collection Group: {0}" -f $bag.ruleCollectionGroupName)
            Write-Host ("Collection Name: {0}" -f $bag.collectionName)
            Write-Host ("Priority: {0}" -f $bag.priority)
            Write-Host ("Action: {0}" -f $bag.action)
            $bag.rules | Format-Table @{L='Name';E={$_.Name}},
                @{L='Description';E={$_.Description}},
                @{L='Protocol';E={$_.Protocols.ProtocolType -join ', '};A='Center';W=100},
                @{L='Port';E={$_.Protocols.Port -join ', '};A='Center';W=100},
                @{L='Source Addresses';E={
                    $addrs = @()
                    if ($_.SourceAddresses) { $addrs += $_.SourceAddresses }
                    if ($_.SourceIpGroups) { $addrs += $_.SourceIpGroups | ForEach-Object { "[IpGroup] " + ($_ -split '/')[-1] } }
                    $addrs -join ', '
                }},
                @{L='Target FQDNs';E={$_.TargetFqdns -join ', '}},
                @{L='Web Categories';E={$_.WebCategories -join ', '}},
                @{L='Target URLs';E={$_.TargetUrls -join ', '}}
        }
    }
    else {
        Write-Host("No Matched Rules")
    }
}

# Match Policy Application Rules Function
# Supports SourceIpGroups, WebCategories, TargetUrls (Policy-specific fields)
function matchPolicyApplicationRules {
    PARAM($ruleBag)
    $matchedRules = [System.Collections.Generic.List[object]]::new()

    $SourceAddress = checkWildcard($SourceAddress)
    $Protocol = checkWildcard($Protocol)
    $DestinationPort = checkWildcard($DestinationPort)

    foreach ($rule in $ruleBag) {
        $srcAddressTest = $False
        $protocolTest = $False
        $dstPortTest = $False
        $dstFqdnTest = $False

        # Build effective source addresses (direct + resolved IpGroups)
        $effectiveSrcAddresses = getEffectiveAddresses -Addresses $rule.SourceAddresses -IpGroups $rule.SourceIpGroups

        # Check: Source Address
        foreach ($src in $effectiveSrcAddresses) {
            $src = checkWildcard($src)
            if ($src -match 'Any' -or $SourceAddress -match 'Any') {
                $srcAddressTest = $True; break
            }
            elseif (isAddressInRange -CompareTo $src -CompareWith $SourceAddress) {
                $srcAddressTest = $True; break
            }
        }
        if ($effectiveSrcAddresses.Count -eq 0) { $srcAddressTest = $True }

        # Check: Protocol (Application rules in Policy still use .Protocols.ProtocolType)
        foreach ($prot in $rule.Protocols.ProtocolType) {
            $prot = checkWildcard($prot)
            if ($prot -match 'Any' -or $Protocol -match 'Any') {
                $protocolTest = $True; break
            }
            elseif ($prot -match $Protocol) {
                $protocolTest = $True; break
            }
        }

        # Check: Destination FQDN / TargetUrls / WebCategories
        # First check TargetFqdns
        $fqdnMatched = $False
        if ($rule.TargetFqdns -and $rule.TargetFqdns.Count -gt 0) {
            foreach ($fqdn in $rule.TargetFqdns) {
                if (matchDestinationUrl -Fqdn $fqdn -UserUrl $DestinationUrl) {
                    $fqdnMatched = $True; break
                }
            }
        }

        # Then check TargetUrls (Premium feature — URL path matching)
        $urlMatched = $False
        if ($rule.TargetUrls -and $rule.TargetUrls.Count -gt 0) {
            foreach ($url in $rule.TargetUrls) {
                $urlRegEx = "^" + $url.replace('.','\.').replace('*','.*') + "$"
                if ($DestinationUrl -match $urlRegEx) {
                    $urlMatched = $True; break
                }
            }
        }

        # WebCategories are category names (e.g., "SearchEngines"), not FQDNs — can't match by URL
        # We include them in output but don't filter on them

        # If rule has TargetFqdns or TargetUrls, at least one must match
        $hasTargets = ($rule.TargetFqdns -and $rule.TargetFqdns.Count -gt 0) -or ($rule.TargetUrls -and $rule.TargetUrls.Count -gt 0)
        if ($hasTargets) {
            $dstFqdnTest = $fqdnMatched -or $urlMatched
        }
        elseif ($rule.WebCategories -and $rule.WebCategories.Count -gt 0) {
            # Rule only has WebCategories — can't match by URL, include if DestinationUrl is Any
            if ($DestinationUrl -eq 'Any') { $dstFqdnTest = $True }
            else { $dstFqdnTest = $False }
        }
        else {
            # No targets at all — skip FQDN check
            $dstFqdnTest = $True
        }

        # Check: Destination Port
        $dstPort = @($rule.Protocols.Port)
        $dstPort = checkWildcard($dstPort)

        if ($dstPort -match 'Any' -or $DestinationPort -match 'Any') {
            $dstPortTest = $True
        }
        elseif ($dstPort -ne 'Any') {
            $dstPortA = buildArray -inputArray $dstPort
            if ($DestinationPort -in $dstPortA) { $dstPortTest = $True }
        }

        Write-Debug ("Policy App - SRC: {0}, Protocol: {1}, Port: {2}, FQDN: {3}" -f $srcAddressTest, $protocolTest, $dstPortTest, $dstFqdnTest)

        if ($srcAddressTest -and $protocolTest -and $dstPortTest -and $dstFqdnTest) {
            $matchedRules.Add($rule)
        }
    }
    $matchedRules
}

#endregion

function Main {
    Write-Host ("############################################################") -ForegroundColor 'Green'
    Write-Host ("Check-AzFirewallRules : Testing which rules match inputed parameters.`n`n") -ForegroundColor 'Green'

    if($Firewall) {
        $theObj = $Object | ConvertTo-JSON -Depth 100
        switch ($CollectionType) {
            Network { mainNetwork -RuleSet ($theObj | ConvertFrom-Json).networkRuleCollections }
            Application { mainApplication -RuleSet ($theObj | ConvertFrom-Json).applicationRuleCollections}
            Nat {return 'NAT Rule Check is Not Yet Implemented!'}
            Default { mainNetwork}
        }
    }
    elseif($FirewallJson) {
        $theFile = (Get-Content $Object -Encoding UTF8 | ConvertFrom-JSON).properties
        switch ($CollectionType) {
            Network { mainNetwork -RuleSet $theFile.networkRuleCollections }
            Application { mainApplication -RuleSet $theFile.applicationRuleCollections}
            Nat {return 'NAT Rule Check is Not Yet Implemented!'}
            Default { mainNetwork}
        }
    }
    elseif($FirewallPolicy) {
        Write-Host ("Mode: Firewall Policy`n") -ForegroundColor 'Cyan'

        # Retrieve all Rule Collection Groups from the Policy
        $rcgs = getPolicyRuleCollectionGroups -PolicyObject $Object
        if ($rcgs.Count -eq 0) {
            Write-Warning "No Rule Collection Groups found for the provided Firewall Policy."
            return
        }
        Write-Host ("Found {0} Rule Collection Group(s)`n" -f @($rcgs).Count)

        switch ($CollectionType) {
            Network { mainPolicyNetwork -RuleCollectionGroups $rcgs }
            Application { mainPolicyApplication -RuleCollectionGroups $rcgs }
            Nat { return 'NAT Rule Check is Not Yet Implemented!' }
            Default { mainPolicyNetwork -RuleCollectionGroups $rcgs }
        }
    }

    Write-Host ("############################################################") -ForegroundColor 'Green'
}

# Call Main Function.
Main
