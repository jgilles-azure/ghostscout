#Requires -Version 7.2
<#
    GhostScout reports: turns saved scans into one uniform device list, grouped by network (VLAN),
    and writes the report and CSV. Loaded by GhostScout.Engine.ps1. Sends nothing.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

#region ---------- Device types ----------

# Every type belongs to one category. Reports list categories in this order.
$TypeCategory = [ordered]@{
    'Restricted equipment' = 'Restricted equipment'; 'Computer using restricted equipment' = 'Restricted equipment'
    'Firewall or gateway' = 'Network'; 'Switch' = 'Network'; 'Access point' = 'Network'; 'Network gear' = 'Network'
    'Domain controller' = 'Servers and storage'; 'Virtual host' = 'Servers and storage'; 'Server' = 'Servers and storage'; 'Storage (NAS)' = 'Servers and storage'
    'Windows computer' = 'Computers'; 'Mac computer' = 'Computers'; 'Computer' = 'Computers'; 'Linux device' = 'Computers'
    'Printer' = 'Printers'; 'Camera or recorder' = 'Cameras and security'; 'Desk phone' = 'Phones'
    'Phone or tablet' = 'Personal devices'; 'Personal device' = 'Personal devices'
    'TV' = 'TV and media'; 'Streaming or voice device' = 'TV and media'; 'Game console' = 'TV and media'
    'Smart home device' = 'Smart home'
    'Not identified' = 'Not identified'
}
$CategoryOrder = @($TypeCategory.Values | Select-Object -Unique) + 'Other'

function Get-DeviceCategory([string]$Type) { if ($TypeCategory.Contains($Type)) { $TypeCategory[$Type] } else { 'Other' } }

function Get-DeviceType($D, [string]$Gateway) {
    # Strongest evidence first. The name and model count more than the maker alone.
    $ports = @("$($D.OpenPorts)" -split '; ' | ForEach-Object { ($_ -split ' ')[0] })
    $id = "$($D.Name) $($D.Model) $($D.WebTitle) $($D.Announces) $($D.Hint)"
    $all = "$id $($D.Vendor) $($D.Certificate) $($D.Software)"
    # A device that only talks to restricted equipment is a computer using it.
    $said = @("$($D.Restricted)" -split '; ' | Where-Object { $_ })
    if ($said -and -not @($said | Where-Object { $_ -notlike '* client' }).Count -and $D.Vendor -notmatch $RestrictedPattern) { return 'Computer using restricted equipment' }
    if ($said -or $D.Vendor -match $RestrictedPattern) { return 'Restricted equipment' }
    if ($all -match 'SonicWall|Fortinet|FortiGate|Palo Alto|WatchGuard|pfSense|Netgate|Meraki MX|Sophos|Check Point') { return 'Firewall or gateway' }
    if ($id -match '\bUDM|\bUDR|\bUCG|\bUSG|\bUXG|UniFi OS|Dream (Machine|Router)' -or ($Gateway -and $D.IP -eq $Gateway)) { return 'Firewall or gateway' }
    if ($id -match 'PlayStation|\bPS[45]\b|Xbox|Nintendo' -or $D.Vendor -match 'Sony Interactive|Nintendo') { return 'Game console' }
    if ($id -match '\bUSW|\bUS-\d|Switch(?!Bot)|Catalyst|ProCurve|\bGS\d{3}|\bEX\d{4}') { return 'Switch' }
    if ($id -match 'U[67](\b|-|Pro|Lite|LR)|\bUAP|nanoHD|Access Point|\bAIR-|Instant On AP|\bAP\d{2,}') { return 'Access point' }
    if ($id -match 'printer|LaserJet|OfficeJet|DeskJet|imageRUNNER|bizhub' -or '9100' -in $ports -or '631' -in $ports -or $D.Vendor -match 'Brother Ind|Lexmark|Kyocera|Ricoh|Xerox|Konica|Seiko Epson|Canon') { return 'Printer' }
    if ($all -match 'Hikvision|Dahua|Axis Communications|Hanwha|Avigilon|Verkada|Reolink|Amcrest|\bNVR\b|\bDVR\b|camera' -or '554' -in $ports) { return 'Camera or recorder' }
    if ('5060' -in $ports -or $all -match 'Polycom|Yealink|Grandstream|\bMitel\b|Avaya|Snom') { return 'Desk phone' }
    # A Chromecast is often named after the TV it is plugged into.
    if ($D.Vendor -match 'Google' -and "$($D.Model) $($D.Announces)" -match 'Chromecast|Google Cast') { return 'Streaming or voice device' }
    if ($id -match 'Roku ?TV|\bTV\b|BRAVIA|webOS|Tizen|\d{2}(TCL|LG|SAM)') { return 'TV' }
    if ($id -match 'Chromecast|Google Home|Nest (Mini|Hub|Audio)|Echo|Fire ?TV|Roku|Sonos|HomePod|Apple ?TV|Google Cast|AirPlay|Media player|Casting' -or $D.Vendor -match 'Amazon|Roku|Sonos') { return 'Streaming or voice device' }
    if ($id -match 'iPhone|iPad|android|Galaxy|Pixel') { return 'Phone or tablet' }
    if ('88' -in $ports -and '389' -in $ports) { return 'Domain controller' }
    if ($all -match 'VMware|ESXi|Proxmox|Hyper-V Server') { return 'Virtual host' }
    if ($all -match 'Synology|QNAP|TrueNAS|Datto|\bNAS\b') { return 'Storage (NAS)' }
    if ($id -match 'iDRAC|\biLO\b|Windows Server|\bSRV|SERVER') { return 'Server' }
    if ($id -match 'MacBook|iMac|Mac ?mini') { return 'Mac computer' }
    if ('445' -in $ports -or '3389' -in $ports -or $D.Hint -match '^MSFT' -or $id -match '^(DESKTOP|LAPTOP)-') { return 'Windows computer' }
    if ($D.Vendor -match 'Espressif|Tuya|Govee|Shelly|iRobot|Ring LLC|Nest Labs|ecobee|Wyze|Signify|Lutron|Belkin|TP-LINK Smart' -or $id -match 'HomeKit|Matter|Robot') { return 'Smart home device' }
    if ($all -match 'Ubiquiti|\bAruba|Cisco|Netgear|TP-Link|Juniper|Ruckus|MikroTik|D-Link|Zyxel') { return 'Network gear' }
    if ('22' -in $ports) { return 'Linux device' }
    if ($D.Vendor -like '(private*') { return 'Personal device' }
    'Not identified'
}

#endregion

#region ---------- One uniform device list ----------

function Test-InNetwork([string]$Ip, [string]$Network) {
    $part = $Network -split '/'
    if (-not (Test-Ipv4 $Ip) -or $part.Count -ne 2) { return $false }
    (Get-SubnetInfo $Ip ([int]$part[1])).Text -eq $Network
}

function Get-NetworkOf([string]$Ip, [string[]]$Known) {
    # A network GhostScout was plugged into has a known size. Any other is taken as a /24.
    if (-not (Test-Ipv4 $Ip)) { return '' }
    foreach ($k in $Known) { if (Test-InNetwork $Ip $k) { return $k } }
    (Get-SubnetInfo $Ip 24).Text
}

function Get-KnownNetwork($Scans) { @($Scans | ForEach-Object { $_.Connection.Subnet } | Where-Object { $_ -and $_ -notlike '169.254.*' } | Select-Object -Unique) }

function New-EmptyDetails { @{ Devices = @{}; Networks = @{} } }

function Get-NetworkLabel([string]$Network, $Details, [string]$Vlan) {
    $n = $Details.Networks[$Network]
    $v = if ($n.Vlan) { $n.Vlan } else { $Vlan }
    @($(if ($v) { "VLAN $v" }), $n.Name | Where-Object { $_ }) -join ' - '
}

function ConvertFrom-SwitchInfo($W) {
    # The switch itself is a device too, so it goes in the list with everything else.
    if (-not $W -or -not ($W.Address -or $W.ChassisMac -or $W.Name)) { return }
    $mac = if ($W.Protocol -eq 'LLDP' -and "$($W.ChassisMac)" -match '^([0-9A-F]{2}-){5}[0-9A-F]{2}$') { $W.ChassisMac } else { '' }
    $model, $software = "$($W.Model)" -split ', ', 2
    [pscustomobject]@{
        IP = "$($W.Address)"; MAC = $mac; Name = "$($W.Name)"; Vendor = (Get-Vendor $mac); Model = "$model"; Software = "$software"
        Type = ''; Kind = $(if ("$($W.Capabilities)" -match 'Access point') { 'Access point' } elseif ("$($W.Capabilities)" -match 'Desk phone') { 'Desk phone' } else { 'Switch' })
        Sources = "Heard: $($W.Protocol)"
    }
}

function Test-JunkName([string]$Name) {
    # Placeholders and bare hardware IDs that some devices announce as their name.
    $Name -match '^(none|null|unknown|localhost)([-_]?\d+)?$' -or $Name -match '^[0-9A-Fa-f]{12}$'
}

function Test-SerialName([string]$Name) {
    # Looks like a serial number. Used only when nothing better was ever heard.
    $Name -cmatch '^[A-Z0-9]{10,16}$' -and $Name -match '\d{5}' -and $Name -match '[A-Z]'
}

function Get-SiteDevice($Scans, $Details) {
    # Newest scan first, so current facts win over old ones.
    if (-not $Details) { $Details = New-EmptyDetails }
    $ordered = @($Scans | Sort-Object Started -Descending)
    $known = @(Get-KnownNetwork $ordered)
    $gateways = @($ordered | ForEach-Object { "$($_.Connection.Gateway)" -split '; ' } | Where-Object { $_ } | Select-Object -Unique)

    $rows = @(foreach ($s in $ordered) {
        # Versions before 0.4 checked ports outside the confirmed range. Those answers are not used.
        $old = "$($s.Tool)" -match 'GhostScout (\d+\.\d+)' -and [version]$Matches[1] -lt [version]'0.4'
        # On your own network the scanning PC belongs in the list. At a client it is only a visitor, so it stays out.
        $self = if ($s.Client -and $s.Client -in $GsSettings.MyNetwork, $GsSettings.MyPractice -and $s.Connection.IP) {
            $pc = if ($s.Connection.Computer) { $s.Connection.Computer } elseif ($s.Copy -eq $GS.Copy) { $env:COMPUTERNAME } else { 'This computer' }
            [pscustomobject]@{ IP = $s.Connection.IP; MAC = $s.Connection.MAC; Name = $pc; Vendor = (Get-Vendor $s.Connection.MAC); Model = ''; Software = 'Windows'; Kind = 'Windows computer'; Sources = 'This computer ran the scan' }
        }
        foreach ($d in @(@($s.Devices) + @($s.Switches | ForEach-Object { ConvertFrom-SwitchInfo $_ }) + @($self))) {
            if ($d) { [pscustomobject]@{ S = $s; D = $d; SkipPorts = ($old -and -not (Test-InNetwork $d.IP $s.Connection.Subnet)) } }
        }
    })
    $ipsOf = @{}
    foreach ($r in $rows) {
        if ($r.D.MAC -and $r.D.IP) {
            if (-not $ipsOf[$r.D.MAC]) { $ipsOf[$r.D.MAC] = [Collections.Generic.HashSet[string]]::new() }
            [void]$ipsOf[$r.D.MAC].Add($r.D.IP)
        }
    }

    # One device per MAC, however many addresses it has. A router has one on every VLAN.
    $groups = [ordered]@{}
    $ownerOf = @{}
    foreach ($r in @(@($rows | Where-Object { $_.D.MAC }) + @($rows | Where-Object { -not $_.D.MAC }))) {
        $d = $r.D
        $key = if ($d.MAC) { if ($ipsOf[$d.MAC] -and $ipsOf[$d.MAC].Count -gt 16) { "$($d.MAC)|$($d.IP)" } else { $d.MAC } }
        elseif ($d.IP) { if ($ownerOf[$d.IP]) { $ownerOf[$d.IP] } else { "ip:$($d.IP)" } }
        else { "name:$($d.Name)" }
        if (-not $groups.Contains($key)) {
            $groups[$key] = @{
                Key = $key; Ips = [Collections.Generic.List[string]]::new(); MAC = ''; Name = ''; Vendor = ''; Model = ''; Software = ''; Hint = ''; Restricted = ''
                OpenPorts = ''; WebTitle = ''; Certificate = ''; Announces = ''; Sources = ''; PlugPoints = ''; TTL = ''; VLAN = ''; Kind = ''; First = ''; Last = ''; Serial = ''
            }
        }
        $g = $groups[$key]
        if ($d.IP) {
            if (-not $g.Ips.Contains($d.IP)) { $g.Ips.Add($d.IP) }
            if (-not $ownerOf[$d.IP]) { $ownerOf[$d.IP] = $key }
        }
        foreach ($f in 'MAC', 'Name', 'Vendor', 'Model', 'Software', 'Hint', 'Restricted', 'TTL', 'VLAN', 'Kind') {
            if ($f -eq 'Name' -and (Test-JunkName $d.Name)) { continue }
            if ($f -eq 'Name' -and (Test-SerialName $d.Name)) { if (-not $g.Serial) { $g.Serial = "$($d.Name)" }; continue }
            if (-not $g[$f] -and $d.$f) { $g[$f] = "$($d.$f)" }
        }
        if (-not $r.SkipPorts) { foreach ($f in 'OpenPorts', 'WebTitle', 'Certificate') { if (-not $g[$f] -and $d.$f) { $g[$f] = "$($d.$f)" } } }
        $g.Announces = Join-Unique $g.Announces "$($d.Announces)"
        $g.Sources = Join-Unique $g.Sources "$($d.Sources)"
        $g.PlugPoints = Join-Unique $g.PlugPoints "$($r.S.PlugPoint)"
        $when = "$($r.S.Started)"
        if (-not $g.Last -or $when -gt $g.Last) { $g.Last = $when }
        if (-not $g.First -or $when -lt $g.First) { $g.First = $when }
    }

    $list = foreach ($g in $groups.Values) {
        $ips = @($g.Ips | Sort-Object { ConvertTo-IpNumber $_ })
        $main = @($ips | Where-Object { $_ -in $gateways })[0]
        if (-not $main) { $main = @($ips | Where-Object { $ip = $_; @($known | Where-Object { Test-InNetwork $ip $_ }).Count })[0] }
        if (-not $main) { $main = $ips[0] }
        $g.IP = "$main"
        if (-not $g.Name) { $g.Name = $g.Serial }
        $isGateway = [bool]@($ips | Where-Object { $_ -in $gateways }).Count
        $type = Get-DeviceType ([pscustomobject]$g) $(if ($isGateway) { $g.IP } else { '' })
        if ($g.Kind -and $type -in 'Network gear', 'Not identified', 'Linux device') { $type = $g.Kind }
        $mine = $Details.Devices[$g.Key]
        if ($mine.Type) { $type = $mine.Type }
        $software = if ($g.Software) { $g.Software } elseif ($g.TTL -and [int]$g.TTL -le 64) { 'Linux, Apple or similar (guess)' } elseif ($g.TTL -and [int]$g.TTL -le 128) { 'Windows (guess)' } else { '' }
        $maker = if ($g.Vendor -like '(private*') { if ("$($g.Name) $($g.Model)" -match 'iPhone|iPad|Mac|Apple') { 'Apple' } else { 'Hidden (private MAC)' } } else { $g.Vendor }
        $network = Get-NetworkOf $g.IP $known
        [pscustomobject]@{
            Key = $g.Key; Network = $network; Networks = @($ips | ForEach-Object { Get-NetworkOf $_ $known } | Select-Object -Unique)
            NetworkLabel = Get-NetworkLabel $network $Details $g.VLAN; VLAN = $g.VLAN
            IP = $g.IP; OtherIPs = @($ips | Where-Object { $_ -ne $g.IP }) -join '; '
            Name = $(if ($mine.Name) { $mine.Name } else { $g.Name }); Category = Get-DeviceCategory $type; Type = $type
            Manufacturer = $maker; Model = $g.Model; MAC = $g.MAC; Location = "$($mine.Location)"; OpenPorts = $g.OpenPorts
            Announces = $g.Announces; Protocols = ($g.Restricted -replace ' client', ' (uses)'); Software = $software; WebTitle = $g.WebTitle; Certificate = $g.Certificate
            FirstSeen = $g.First; LastSeen = $g.Last; FoundBy = $g.Sources; PlugPoints = $g.PlugPoints; Notes = "$($mine.Notes)"
        }
    }
    $list | Sort-Object { if ($_.IP) { ConvertTo-IpNumber (($_.Network -split '/')[0]) } else { [long]::MaxValue } }, { $CategoryOrder.IndexOf($_.Category) }, { if ($_.IP) { ConvertTo-IpNumber $_.IP } else { 0 } }
}

function Get-SiteNetwork($Scans, $Devices, $Details) {
    # One line per network or VLAN: its name, range, gateway and how well it was covered.
    if (-not $Details) { $Details = New-EmptyDetails }
    $nets = @($Devices | ForEach-Object { $_.Networks } | Where-Object { $_ }) + @(Get-KnownNetwork $Scans) | Select-Object -Unique
    foreach ($n in ($nets | Sort-Object { ConvertTo-IpNumber (($_ -split '/')[0]) })) {
        $here = @($Devices | Where-Object { $_.Network -eq $n })
        $plugged = @($Scans | Where-Object { $_.Connection.Subnet -eq $n })
        $gw = @($plugged | ForEach-Object { ("$($_.Connection.Gateway)" -split '; ')[0] } | Where-Object { $_ })[0]
        $gwDevice = @($Devices | Where-Object { $_.Type -eq 'Firewall or gateway' -and $n -in $_.Networks })[0]
        if (-not $gw -and $gwDevice) { $gw = @(@($gwDevice.IP) + ($gwDevice.OtherIPs -split '; ') | Where-Object { Test-InNetwork $_ $n })[0] }
        $vlan = "$($Details.Networks[$n].Vlan)"
        if (-not $vlan) { $vlan = "$(@($here | Where-Object { $_.VLAN } | ForEach-Object { $_.VLAN })[0])" }
        if (-not $vlan) { $vlan = "$(@($plugged | ForEach-Object { $_.Switches } | Where-Object { $_.VLAN } | ForEach-Object { $_.VLAN })[0])" }
        [pscustomobject]@{
            Network = $n; VLAN = $vlan; Name = "$($Details.Networks[$n].Name)"
            Gateway = "$gw$(if ($gw -and $gwDevice.Name) { " ($($gwDevice.Name))" })"; Devices = $here.Count
            Coverage = $(if (@($plugged | Where-Object { $_.WhatRan -match 'pinged' }).Count) { 'Scanned' } elseif (@($plugged | Where-Object { $_.Mirror }).Count) { 'Listened on a mirror port' } elseif ($plugged.Count) { 'Listened only' }
                elseif (@($here | Where-Object { $_.FoundBy -match 'Imported' }).Count) { 'From firewall list' } elseif (-not $here.Count) { 'Only the router was heard' } else { 'Overheard, not scanned' })
        }
    }
}

function Get-SiteFinding($Scans, $Devices, $Networks) {
    # Plain facts worth a second look. Nothing here is tested or attacked, only read from the scans.
    foreach ($s in $Scans) {
        $sw = @($s.Switches | Where-Object { $_ -and $_.Port })[0]
        if ($sw -and $s.PlugPoint -match 'switch' -and $s.PlugPoint -match '(\d+)\D*$') {
            $typed = $Matches[1]
            if ($sw.Port -match '(\d+)\D*$' -and $Matches[1] -ne $typed) { "Plug point: the form says ""$($s.PlugPoint)"", but the switch says $($sw.Port) on $($sw.Name)." }
        }
        $others = @($Devices | Where-Object {
            $_.MAC -and $_.Network -and $_.Network -ne $s.Connection.Subnet -and $_.Networks.Count -eq 1 -and "$($_.PlugPoints)".Contains("$($s.PlugPoint)") -and
            $_.FoundBy -match 'Heard: (ARP|mDNS|NetBIOS|SSDP|UDP)' -and $_.FoundBy -notmatch 'relayed|Imported'
        } | ForEach-Object { $_.Network } | Select-Object -Unique)
        if ($s.Connection.Subnet -and $others.Count) { "VLAN separation: broadcasts from $($others -join ', ') reached $(if ($sw) { "$($sw.Port) on $($sw.Name)" } else { $s.PlugPoint }). The switch port probably carries every VLAN. A port for one computer normally carries only its own." }
        if (@($s.DhcpServers | Where-Object { $_ }).Count -gt 1) { "DHCP: more than one server answered at $($s.PlugPoint): $(@($s.DhcpServers) -join ', ')." }
        $twice = @($s.Devices | Where-Object { $_.IP -and $_.MAC } | Group-Object IP | Where-Object { @($_.Group.MAC | Select-Object -Unique).Count -gt 1 })
        foreach ($t in $twice) { "Duplicate address: $($t.Name) was used by $(@($t.Group.MAC | Select-Object -Unique) -join ' and ')." }
    }
    foreach ($net in @($Devices | Where-Object { $_.Category -eq 'Restricted equipment' -and $_.Network } | ForEach-Object { $_.Network } | Select-Object -Unique)) {
        $mixed = @($Devices | Where-Object { $_.Network -eq $net -and $_.Category -in 'Computers', 'Printers', 'Personal devices', 'TV and media', 'Smart home' })
        if ($mixed) { "Restricted equipment shares $net with $($mixed.Count) everyday device(s), such as $(if ($mixed[0].Name) { $mixed[0].Name } else { $mixed[0].Type }). It is safer on a network of its own." }
    }
    $label = { "$(if ($_.Name) { $_.Name } else { $_.Type }) ($($_.IP))" }
    $telnet = @($Devices | Where-Object { $_.OpenPorts -match '(^|; )23 ' })
    if ($telnet) { "Telnet is open, which sends passwords unprotected: $(($telnet | ForEach-Object $label) -join ', ')." }
    $rdp = @($Devices | Where-Object { $_.OpenPorts -match '(^|; )3389 ' })
    if ($rdp) { "Remote Desktop is reachable: $(($rdp | ForEach-Object $label) -join ', ')." }
    foreach ($d in $Devices) {
        if ($d.Certificate -match 'expires (\d{4}-\d{2}-\d{2})') {
            $left = [int]([datetime]$Matches[1] - (Get-Date).Date).TotalDays
            if ($left -lt 0) { "Certificate expired on $($Matches[1]): $(if ($d.Name) { $d.Name } else { $d.IP })." }
            elseif ($left -le 60) { "Certificate expires in $left days: $(if ($d.Name) { $d.Name } else { $d.IP })." }
        }
    }
    foreach ($d in @($Devices | Where-Object { $_.Type -eq 'Not identified' } | Select-Object -First 15)) {
        "Not identified: $(@($d.IP, $d.MAC, $d.Manufacturer | Where-Object { $_ }) -join ', '). Name it under Sites > Edit devices."
    }
    $more = @($Devices | Where-Object { $_.Type -eq 'Not identified' }).Count - 15
    if ($more -gt 0) { "$more more devices were not identified. They are listed below under Not identified." }
    if ($Networks) {
        $quiet = @($Networks | Where-Object { $_.Devices -eq 0 } | ForEach-Object { if ($_.Name) { $_.Name } else { $_.Network } })
        if ($quiet) { "Nothing but the router was heard on: $($quiet -join ', '). Plug in there, or use Add from firewall, to fill them in." }
    }
}

#endregion

#region ---------- Names and locations you add by hand ----------

function Read-SiteDetails([string]$Folder) {
    $plain = Join-Path $Folder 'site-details.json'
    $text = if (Test-Path -LiteralPath "$plain.cms") { Unprotect-CmsMessage -Content (Get-Content -LiteralPath "$plain.cms" -Raw) }
    elseif (Test-Path -LiteralPath $plain) { Get-Content -LiteralPath $plain -Raw }
    $d = if ($text) { $text | ConvertFrom-Json -AsHashtable } else { @{} }
    foreach ($part in 'Devices', 'Networks') { if (-not $d[$part]) { $d[$part] = @{} } }
    $d
}

function Save-SiteDetails([string]$Folder, $Details) {
    $json = $Details | ConvertTo-Json -Depth 5
    $plain = Join-Path $Folder 'site-details.json'
    if ($Folder -match '\\Reports\\Government\\') {
        $locked = Protect-CmsMessage -Content $json -To (Get-ReportCertificate).Thumbprint
        Set-Content -LiteralPath "$plain.cms" -Value $locked -Encoding ascii
    }
    else { Set-Content -LiteralPath $plain -Value $json -Encoding utf8 }
}

function Get-GsDetails([string]$Folder) {
    $scans = @(Read-SiteScans $Folder)
    if ($scans.Count -eq 0) { throw 'No scans are saved for that site yet.' }
    $details = Read-SiteDetails $Folder
    $devices = @(Get-SiteDevice $scans $details)
    [pscustomobject]@{ Folder = $Folder; Title = "$($scans[0].Client) - $($scans[0].Site)"; Devices = $devices; Networks = @(Get-SiteNetwork $scans $devices $details) }
}

function Save-GsDetails([string]$Folder, [object[]]$Devices, [object[]]$Networks) {
    # Keeps only what you changed, tied to the device's MAC, so it survives the next scan.
    $auto = @{}
    foreach ($a in (Get-SiteDevice @(Read-SiteScans $Folder) (New-EmptyDetails))) { $auto[$a.Key] = $a }
    $details = New-EmptyDetails
    foreach ($d in $Devices) {
        $keep = @{}
        foreach ($f in 'Name', 'Type') { $v = "$($d.$f)".Trim(); if ($v -and $v -cne "$($auto[$d.Key].$f)") { $keep[$f] = $v } }
        foreach ($f in 'Location', 'Notes') { $v = "$($d.$f)".Trim(); if ($v) { $keep[$f] = $v } }
        if ($keep.Count) { $details.Devices[$d.Key] = $keep }
    }
    foreach ($n in $Networks) {
        $v = "$($n.VLAN)".Trim(); $name = "$($n.Name)".Trim()
        if ($v -and $v -notmatch '^\d{1,4}$') { throw "VLAN for $($n.Network) must be a number." }
        if ($v -or $name) { $details.Networks[$n.Network] = @{ Vlan = $v; Name = $name } }
    }
    Save-SiteDetails $Folder $details
    Write-Step "Saved names and locations: $($details.Devices.Count) device(s), $($details.Networks.Count) network(s)." 'Green'
    $true
}

function Move-GsSite([string]$Folder, [string]$Client, [string]$Site) {
    # Refiles scans that were saved under the wrong client.
    $scans = @(Read-SiteScans $Folder)
    if ($scans.Count -eq 0) { throw 'There are no scans to move.' }
    $Client = $Client.Trim(); $Site = $Site.Trim()
    if (-not ($Client -and $Site)) { throw 'Pick the client and site to move the scans to.' }
    $from = $scans[0].Mode
    $row = @(Get-GsClient | Where-Object { $_.Client -eq $Client })[0]
    $to = if ($row) { $row.Section } else { $from }
    if ($from -eq 'Government' -and $to -ne 'Government') { throw 'Government scans can only move to another Government client.' }
    $target = Get-SiteFolder $to $Client $Site
    if ($target -eq $Folder) { throw 'The scans are already there.' }
    $oldClient = $scans[0].Client; $oldSite = $scans[0].Site

    New-Item -ItemType Directory -Path $target -Force | Out-Null
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Name -match '^scan-.*\.json(\.cms)?$' })) {
        $raw = Get-Content -LiteralPath $f.FullName -Raw
        $scan = if ($f.Name -like '*.cms') { Unprotect-CmsMessage -Content $raw | ConvertFrom-Json } else { $raw | ConvertFrom-Json }
        $scan.Client = $Client; $scan.Site = $Site; $scan.Mode = $to
        $scan.Log = @($scan.Log) + "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  Refiled from $oldClient, $oldSite."
        $json = $scan | ConvertTo-Json -Depth 8
        $new = Join-Path $target ($f.Name -replace '\.cms$', '')
        if ($to -eq 'Government') { Set-Content -LiteralPath "$new.cms" -Value (Protect-CmsMessage -Content $json -To (Get-ReportCertificate).Thumbprint) -Encoding ascii }
        else { Set-Content -LiteralPath $new -Value $json -Encoding utf8 }
        Remove-Item -LiteralPath $f.FullName -Force   # only reached once the new copy is written
    }
    # Names added by hand move too, without replacing any that are already at the target.
    $mine = Read-SiteDetails $Folder
    $theirs = Read-SiteDetails $target
    foreach ($part in 'Devices', 'Networks') { foreach ($k in @($mine[$part].Keys)) { if (-not $theirs[$part][$k]) { $theirs[$part][$k] = $mine[$part][$k] } } }
    if ($theirs.Devices.Count + $theirs.Networks.Count) { Save-SiteDetails $target $theirs }
    $photos = Join-Path $Folder 'Photos'
    $hasPhotos = [bool]@(Get-ChildItem -LiteralPath $photos -File -ErrorAction SilentlyContinue).Count
    if ($hasPhotos) {
        New-Item -ItemType Directory -Path (Join-Path $target 'Photos') -Force | Out-Null
        Get-ChildItem -LiteralPath $photos -File | ForEach-Object {
            $dest = Join-Path $target 'Photos' $_.Name
            if (-not (Test-Path -LiteralPath $dest)) { Move-Item -LiteralPath $_.FullName -Destination $dest }
        }
    }
    # Old reports carry the wrong client name, so they go. They can always be made again.
    foreach ($name in 'site-report.html', 'devices.csv', 'devices-UNENCRYPTED.csv', 'site-details.json', 'site-details.json.cms') { Remove-Item -LiteralPath (Join-Path $Folder $name) -Force -ErrorAction SilentlyContinue }
    foreach ($dir in $photos, $Folder, (Split-Path -Parent $Folder)) { if ((Test-Path -LiteralPath $dir) -and -not @(Get-ChildItem -LiteralPath $dir -Force).Count) { Remove-Item -LiteralPath $dir -Force } }

    # Take the old site off the list, but keep the client.
    $rows = @(Get-GsClient)
    $hit = @($rows | Where-Object { $_.Client -eq $oldClient -and $_.Site -eq $oldSite })[0]
    if ($hit -and -not (Test-Path -LiteralPath $Folder)) {
        if (@($rows | Where-Object { $_.Client -eq $oldClient }).Count -gt 1) { $rows = @($rows | Where-Object { $_ -ne $hit }) } else { $hit.Site = '' }
        Save-ClientList $rows
    }
    [void](Add-GsClient $Client $Site $to '')
    Write-Step "Moved $($scans.Count) scan(s) from $oldClient, $oldSite to $Client, $Site." 'Green'
    Get-GsClient
}

#endregion

#region ---------- Report page and CSV ----------

function E($Text) { [Net.WebUtility]::HtmlEncode([string]$Text) }

$Css = @'
:root{--ink:#17221b;--soft:#56665c;--line:#d9e2dc;--band:#07150d;--green:#0b6b34}
*{box-sizing:border-box}body{font:13px/1.5 "Segoe UI",Arial,sans-serif;color:var(--ink);margin:0 auto;max-width:1280px;background:#fff}
header{background:var(--band);color:#eafff1;padding:26px 32px;display:flex;justify-content:space-between;gap:24px;align-items:flex-end}
header h1{font-size:26px;line-height:1.2;margin:6px 0 2px}header .brand{color:#00ff66;font:700 13px Consolas,monospace;letter-spacing:.06em}
header .meta{text-align:right;font-size:12px;line-height:1.7;color:#b9d8c5}main{padding:8px 32px 32px}
h2{font-size:18px;margin:34px 0 10px;padding-bottom:6px;border-bottom:2px solid var(--green)}h3{font-size:15px;margin:22px 0 6px}
.sub{color:var(--soft);margin:0 0 10px}.banner{background:#fff6df;border:1px solid #d9a93a;padding:9px 14px;margin:18px 0 0}
.tiles{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0 0}.tile{border:1px solid var(--line);padding:10px 14px;min-width:112px}
.tile b{display:block;font-size:22px;line-height:1.2;color:var(--green)}.tile span{color:var(--soft);font-size:12px}
table{border-collapse:collapse;width:100%}table.even{table-layout:fixed;min-width:900px}th,td{text-align:left;vertical-align:top;padding:6px 9px;border-bottom:1px solid var(--line);overflow-wrap:anywhere}
th{background:#eaf2ed;font-weight:600;white-space:nowrap}tr.cat td{background:#f6f9f7;font-weight:600;color:var(--green);padding-top:9px}
.scroll{overflow-x:auto}.mono{font-family:Consolas,monospace;white-space:nowrap}.none{color:#9aa8a0}
.net{border:1px solid var(--line);margin:0 0 18px;break-inside:auto}.nethead{background:#e3efe8;padding:10px 14px;display:flex;flex-wrap:wrap;gap:4px 26px;align-items:baseline}
.nethead b{font-size:15px}.nethead span{color:var(--soft)}
.photos{display:flex;flex-wrap:wrap;gap:14px}.photos figure{margin:0;width:260px}.photos img{width:100%}
pre{background:#f3f7f4;padding:12px;overflow-x:auto;font-size:11px;white-space:pre-wrap}
.wm{position:fixed;inset:0;display:flex;flex-direction:column;justify-content:space-around;align-items:center;pointer-events:none;overflow:hidden;z-index:9}
.wm span{font:700 38px Consolas,monospace;color:#0b6b34;opacity:.06;transform:rotate(-24deg);white-space:nowrap}
.mark{margin-top:36px;border-top:1px solid var(--line);padding-top:10px;font:11px Consolas,monospace;color:var(--soft)}
@page{size:letter landscape;margin:11mm}
@media print{body{max-width:none;font-size:10.5px}header,.nethead,th,tr.cat td{-webkit-print-color-adjust:exact;print-color-adjust:exact}tr,.tile,h2,h3,.nethead{break-inside:avoid}h2,h3,.nethead,tr.cat{break-after:avoid}thead{display:table-header-group}.scroll{overflow:visible}}
'@

function New-HtmlTable([string[]]$Headers, $Rows, [string[]]$Mono, [string]$GroupBy, [int[]]$Widths) {
    # Same look everywhere. A dash means GhostScout did not find it.
    $sb = [Text.StringBuilder]::new()
    [void]$sb.Append($(if ($Widths) { '<div class="scroll"><table class="even"><colgroup>' + (($Widths | ForEach-Object { "<col style='width:$_%'>" }) -join '') + '</colgroup><thead><tr>' } else { '<div class="scroll"><table><thead><tr>' }))
    foreach ($h in $Headers) { [void]$sb.Append("<th>$(E $h)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    $group = $null
    foreach ($r in @($Rows)) {
        if (-not $r) { continue }
        if ($GroupBy -and $r.$GroupBy -ne $group) {
            $group = $r.$GroupBy
            [void]$sb.Append("<tr class='cat'><td colspan='$($Headers.Count)'>$(E $group)</td></tr>")
        }
        [void]$sb.Append('<tr>')
        foreach ($h in $Headers) {
            $v = [string]$r.$h
            if (-not $v) { [void]$sb.Append('<td class="none">&ndash;</td>'); continue }
            $class = if ($h -in $Mono) { ' class="mono"' } else { '' }
            [void]$sb.Append("<td$class>$(E $v)</td>")
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</tbody></table></div>')
    $sb.ToString()
}

function New-SiteHtml($Scans, $Devices, [string]$Folder, [string]$ReportId, $Details) {
    if (-not $Details) { $Details = New-EmptyDetails }
    $Devices = @($Devices)
    $first = @($Scans)[0]
    $networks = @(Get-SiteNetwork $Scans $Devices $Details)
    $findings = @(Get-SiteFinding $Scans $Devices $networks | Select-Object -Unique)
    $sb = [Text.StringBuilder]::new()
    $add = { param($Html) [void]$sb.Append($Html) }

    & $add "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='generator' content='$(E (Get-GsMark $ReportId))'><title>$(E "$($first.Client) - $($first.Site) network discovery")</title><style>$Css</style></head><body>"
    $wm = E "GHOSTSCOUT // $($GS.Owner.ToUpper()) // $ReportId"
    & $add "<div class='wm' aria-hidden='true'><span>$wm</span><span>$wm</span><span>$wm</span></div>"
    & $add "<header><div><div class='brand'>GHOSTSCOUT NETWORK DISCOVERY</div><h1>$(E $first.Client)</h1><div>$(E $first.Site)</div></div><div class='meta'>Prepared by $(E $GS.Owner)<br>$(Get-Date -Format 'MMMM d, yyyy')<br>Section: $(E $first.Mode)<br>Report $(E $ReportId)</div></header><main>"
    & $add "<p class='banner'><b>Confidential.</b> This describes a private network. Share it only with people who need it.</p>"

    # Summary
    & $add "<div class='tiles'><div class='tile'><b>$($networks.Count)</b><span>Networks</span></div><div class='tile'><b>$($Devices.Count)</b><span>Devices</span></div>"
    foreach ($cat in $CategoryOrder) {
        $n = @($Devices | Where-Object { $_.Category -eq $cat }).Count
        if ($n) { & $add "<div class='tile'><b>$n</b><span>$(E $(if ($cat -eq 'Network') { 'Network equipment' } else { $cat }))</span></div>" }
    }
    & $add '</div>'

    if ($findings) {
        & $add '<h2>Things to check</h2><ul>'
        foreach ($f in $findings) { & $add "<li>$(E $f)</li>" }
        & $add '</ul>'
    }

    # Restricted equipment always gets its own section, whichever network it is on.
    $control = @($Devices | Where-Object { $_.Category -eq 'Restricted equipment' })
    if ($control) {
        $ctlRows = foreach ($d in $control) {
            [pscustomobject]@{ Network = $(if ($d.NetworkLabel) { "$($d.NetworkLabel) ($($d.Network))" } else { $d.Network }); IP = $d.IP; Name = $d.Name; Type = $d.Type; Protocols = $d.Protocols
                'Make and model' = (@($d.Manufacturer, $d.Model | Where-Object { $_ }) -join ', '); MAC = $d.MAC; Location = $d.Location }
        }
        & $add '<h2>Restricted equipment</h2>'
        & $add (New-HtmlTable 'Network', 'IP', 'Name', 'Type', 'Protocols', 'Make and model', 'MAC', 'Location' $ctlRows 'IP', 'MAC')
        # Say what really happened: a network that was pinged may include these devices.
        $touched = @($Scans | Where-Object { $_.WhatRan -match 'pinged' -and $_.Connection.Subnet -in $control.Network } | ForEach-Object { $_.Connection.Subnet } | Select-Object -Unique)
        $note = if ($touched) { "$($touched -join ', ') was pinged, so some of these devices may have received a ping. See the record at the end." } else { 'Found by listening or from an imported list. Nothing was sent to these devices.' }
        & $add "<p class='sub'>$(E $note)</p>"
    }

    # Networks
    $netRows = foreach ($n in $networks) {
        [pscustomobject]@{ VLAN = $n.VLAN; Name = $n.Name; 'IP range' = $n.Network; Gateway = $n.Gateway; Devices = "$($n.Devices)"; Coverage = $n.Coverage }
    }
    & $add '<h2>Networks and VLANs</h2>'
    & $add (New-HtmlTable 'VLAN', 'Name', 'IP range', 'Gateway', 'Devices', 'Coverage' $netRows 'IP range', 'Gateway')
    & $add "<p class='sub'>Overheard networks were not scanned, so their device counts are partial and their range is taken as a /24.</p>"

    # Devices, one block per network
    & $add '<h2>Devices by network</h2>'
    $cols = 'IP', 'Name', 'Type', 'Make and model', 'MAC', 'Location', 'Open ports'
    $wide = 11, 16, 15, 19, 13, 11, 15
    $row = { [pscustomobject]@{ Category = $_.Category; IP = $_.IP; Name = $_.Name; Type = $_.Type; 'Make and model' = (@($_.Manufacturer, $_.Model | Where-Object { $_ }) -join ', '); MAC = $_.MAC; Location = $_.Location; 'Open ports' = $_.OpenPorts } }
    foreach ($n in $networks) {
        $here = @($Devices | Where-Object { $_.Network -eq $n.Network })
        if (-not $here) { continue }   # empty networks are in the table above
        $title = @($(if ($n.VLAN) { "VLAN $($n.VLAN)" }), $n.Name | Where-Object { $_ }) -join ' - '
        if (-not $title) { $title = $n.Network }
        & $add "<section class='net'><div class='nethead'><b>$(E $title)</b>$(if ($title -ne $n.Network) { "<span class='mono'>$(E $n.Network)</span>" })<span>Gateway $(E $(if ($n.Gateway) { $n.Gateway } else { 'not found' }))</span><span>$($here.Count) $(if ($here.Count -eq 1) { 'device' } else { 'devices' })</span><span>$(E $n.Coverage)</span></div>"
        & $add (New-HtmlTable $cols ($here | ForEach-Object $row) @('IP', 'MAC') 'Category' $wide)
        & $add '</section>'
    }
    $lost = @($Devices | Where-Object { -not $_.Network })
    if ($lost) { & $add '<h3>No IP address seen</h3>'; & $add (New-HtmlTable $cols ($lost | ForEach-Object $row) @('IP', 'MAC') 'Category' $wide) }
    & $add "<p class='sub'>Type is worked out from names, makers and open ports unless it was set by hand. A dash means not found.</p>"

    # Full details
    $more = foreach ($d in $Devices) {
        [pscustomobject]@{
            Name = $(if ($d.Name) { $d.Name } else { $d.Type }); IP = $d.IP; 'Other addresses' = $d.OtherIPs; Software = $d.Software; Services = $d.Announces; 'Web page' = $d.WebTitle
            Certificate = $d.Certificate; 'First seen' = "$($d.FirstSeen)".Split(' ')[0]; 'Last seen' = "$($d.LastSeen)".Split(' ')[0]; 'Found by' = ($d.FoundBy -replace 'Heard: ', ''); Notes = $d.Notes
        }
    }
    & $add '<h2>More about each device</h2>'
    & $add (New-HtmlTable 'Name', 'IP', 'Other addresses', 'Software', 'Services', 'Web page', 'Certificate', 'First seen', 'Last seen', 'Found by', 'Notes' $more 'IP')

    # Where the laptop was plugged in
    $plugRows = foreach ($s in $Scans) {
        $k = $s.Connection
        $w = @($s.Switches | Where-Object { $_ })[0]
        [pscustomobject]@{
            'Plug point' = $s.PlugPoint; Date = $s.Started; Switch = $w.Name; 'Switch port' = (@($w.Port, $w.PortDescription | Where-Object { $_ }) -join ', '); 'My IP' = $k.IP; Gateway = $k.Gateway
            DNS = $k.DNS; DHCP = $k.DHCP; Domain = $k.Domain; Speed = $k.Speed; 'Public IP' = $k.PublicIP
        }
    }
    & $add '<h2>Where I plugged in</h2>'
    & $add (New-HtmlTable 'Plug point', 'Date', 'Switch', 'Switch port', 'My IP', 'Gateway', 'DNS', 'DHCP', 'Domain', 'Speed', 'Public IP' $plugRows 'My IP', 'Gateway')

    if ($Folder) {
        $photos = @(Get-ChildItem -LiteralPath (Join-Path $Folder 'Photos') -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.jpg', '.jpeg', '.png' })
        if ($photos) {
            & $add '<h2>Photos</h2><div class="photos">'
            foreach ($p in $photos) { & $add "<figure><img src='Photos/$([uri]::EscapeDataString($p.Name).Replace("'", '%27'))' alt=''><figcaption>$(E $p.BaseName)</figcaption></figure>" }
            & $add '</div>'
        }
    }

    & $add '<h2>Record of what was done</h2>'
    foreach ($s in $Scans) {
        $who = if ($s.Approver) { " Approved by $($s.Approver), ticket $($s.Ticket)." } else { '' }
        & $add "<h3>$(E $s.PlugPoint)</h3><p class='sub'>$(E $s.WhatRan). Restricted equipment possible: $(E $s.Sensitive).$(E $who)</p><pre>$(E (@($s.Log) -join "`n"))</pre>"
    }
    & $add "<p class='mark'>$(E (Get-GsMark $ReportId))</p></main></body></html>"
    $sb.ToString()
}

function Export-DeviceCsv($Devices, $Networks, [string]$Path, [string]$ReportId) {
    $netOf = @{}
    foreach ($n in $Networks) { $netOf[$n.Network] = $n }
    $Devices | ForEach-Object {
        $d = $_
        $n = if ($d.Network) { $netOf[$d.Network] }
        $row = [ordered]@{ VLAN = $n.VLAN; NetworkName = $n.Name; Network = $d.Network }
        foreach ($c in 'IP', 'OtherIPs', 'Name', 'Category', 'Type', 'Manufacturer', 'Model', 'MAC', 'Location', 'OpenPorts', 'Protocols', 'Announces', 'Software', 'WebTitle', 'Certificate', 'FirstSeen', 'LastSeen', 'FoundBy', 'PlugPoints', 'Notes') { $row[$c] = $d.$c }
        foreach ($c in @($row.Keys)) {
            # A name starting with = + - @ could run as a formula in Excel, so it is made plain text.
            $v = [string]$row[$c]
            $row[$c] = if ($v -match '^[=+\-@]') { "'$v" } else { $v }
        }
        $row['GhostScoutID'] = $ReportId
        [pscustomobject]$row
    } | Export-Csv -LiteralPath $Path -Encoding utf8BOM
}

function Export-GsReport([string]$Folder) {
    # Standard: saves site-report.html and devices.csv. Government: a temporary copy the window deletes after reading.
    $scans = @(Read-SiteScans $Folder)
    if ($scans.Count -eq 0) { throw 'No scans are saved for that site yet.' }
    $details = Read-SiteDetails $Folder
    $devices = @(Get-SiteDevice $scans $details)
    $id = New-GsId 'GSR'
    Register-GsReport $id $scans[0] 'Report'
    if ($scans[0].Mode -eq 'Government') {
        $path = Join-Path $GS.Root "view-$([guid]::NewGuid()).html"
        New-SiteHtml $scans $devices '' $id $details | Set-Content -LiteralPath $path -Encoding utf8
        return [pscustomobject]@{ Path = $path; Temporary = $true }
    }
    $path = Join-Path $Folder 'site-report.html'
    New-SiteHtml $scans $devices $Folder $id $details | Set-Content -LiteralPath $path -Encoding utf8
    Export-DeviceCsv $devices @(Get-SiteNetwork $scans $devices $details) (Join-Path $Folder 'devices.csv') $id
    Write-Step 'Saved site-report.html and devices.csv in the site folder.' 'Green'
    [pscustomobject]@{ Path = $path; Temporary = $false }
}

function Export-GsCsv([string]$Folder) {
    $scans = @(Read-SiteScans $Folder)
    if ($scans.Count -eq 0) { throw 'No scans are saved for that site yet.' }
    $details = Read-SiteDetails $Folder
    $devices = @(Get-SiteDevice $scans $details)
    $path = Join-Path $Folder $(if ($scans[0].Mode -eq 'Government') { 'devices-UNENCRYPTED.csv' } else { 'devices.csv' })
    $id = New-GsId 'GSR'
    Register-GsReport $id $scans[0] 'CSV'
    Export-DeviceCsv $devices @(Get-SiteNetwork $scans $devices $details) $path $id
    Write-Step "Saved $path" 'Green'
    $path
}

#endregion
