<#
    The choices shown in GhostScout's dropdowns. Every dropdown also accepts typed text.
    Client names are NOT in here. They live in %LOCALAPPDATA%\GhostScout\clients.csv on this computer.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

$GsAreas = 'Server room', 'Main closet (MDF)', 'Network closet (IDF)', 'Office', 'Front desk', 'Conference room',
    'Basement', 'Warehouse', 'Electrical room', 'Outdoor cabinet'

$GsDevices = 'Switch', 'Core switch', 'PoE switch', 'Unmanaged switch', 'Firewall', 'Router', 'ISP modem or handoff', 'Patch panel',
    'Wall jack', 'Access point', 'IP phone pass-through', 'Server', 'Wireless bridge'

$GsBrands = 'Cisco', 'Cisco Meraki', 'Netgear', 'Ubiquiti UniFi', 'SonicWall', 'Palo Alto', 'Fortinet', 'HPE Aruba', 'Dell',
    'Juniper', 'WatchGuard', 'Sophos', 'Check Point', 'Barracuda', 'Netgate pfSense', 'TP-Link', 'D-Link', 'Linksys', 'MikroTik',
    'Ruckus', 'Extreme Networks', 'Arista', 'Zyxel', 'Peplink', 'Cradlepoint', 'Verizon', 'Spectrum', 'Optimum', 'Unknown (no label)'

$GsSiteIdeas = @{
    Standard   = @('Main Office', 'Branch Office', 'Warehouse', 'Data Center', 'Remote Office')
    Government = @('Main Office', 'Annex', 'City Hall', 'Library', 'Public Works', 'Data Center')
}

function Get-GsPortName([string]$Brand, [string]$Device) {
    # Port names the way each brand prints them, then plain numbers.
    $isWall = $Device -match 'Patch|Wall'
    $isBox = $Device -match 'Firewall|Router|modem'
    $special = @()
    if ($isWall) { }
    elseif ($Brand -eq 'SonicWall') { $special = 0..9 | ForEach-Object { "X$_" } }
    elseif ($Brand -eq 'Palo Alto') { $special = @(1..12 | ForEach-Object { "ethernet1/$_" }) + 'management' }
    elseif ($Brand -eq 'Fortinet' -and $isBox) { $special = @('wan1', 'wan2', 'dmz', 'internal') + @(1..12 | ForEach-Object { "port$_" }) }
    elseif ($Brand -eq 'Cisco') {
        $special = if ($isBox) { @(0..3 | ForEach-Object { "Gi0/0/$_" }) + 'Mgmt' }
        else { @(1..48 | ForEach-Object { "Gi1/0/$_" }) + @(1..4 | ForEach-Object { "Te1/1/$_" }) }
    }
    elseif ($isBox) { $special = 'LAN', 'LAN 1', 'LAN 2', 'WAN', 'Management' }
    $plain = @(1..48 | ForEach-Object { "Port $_" })
    if (-not $isWall) { $plain += @(1..4 | ForEach-Object { "SFP $_" }) + 'Uplink' }
    @($special) + $plain | Where-Object { $_ }
}

# Import sources, each with how to get the list out of that device.
$GsSources = [ordered]@{
    'SonicWall ARP table'       = 'Open the ARP page in the SonicWall, select the table, copy it, and paste it below.'
    'SonicWall DHCP leases'     = 'Open the DHCP lease list in the SonicWall, copy it, and paste it below.'
    'Cisco ARP table'           = 'Run:  show ip arp    then copy the output and paste it below.'
    'Fortinet ARP table'        = 'Run:  get system arp    then copy the output and paste it below.'
    'Palo Alto ARP table'       = 'Run:  show arp all    then copy the output and paste it below.'
    'HPE Aruba ARP table'       = 'Run:  show arp    then copy the output and paste it below.'
    'Netgear ARP table'         = 'Open the ARP table in the switch web page, copy it, and paste it below.'
    'UniFi client list'         = 'Export or copy the client list from UniFi Network. It needs both the IP and the MAC columns.'
    'Meraki client list'        = 'Download the client list as CSV from the Meraki dashboard and pick the file. It needs both the IP and the MAC columns.'
    'Windows DHCP leases'       = 'On the DHCP server run:  Get-DhcpServerv4Scope | Get-DhcpServerv4Lease | Export-Csv leases.csv    then pick that file.'
    'Windows ARP table'         = 'On a server run:  arp -a    then copy the output and paste it below.'
    'Other list'                = 'Any text or CSV works if each line has an IP address and a MAC address.'
}
