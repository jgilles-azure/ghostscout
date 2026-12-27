#Requires -Version 7.2
<#
    GhostScout engine: all scanning, safety and report logic. No windows and no prompts.
    Never logs in to anything, never tries passwords, never changes a device.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'GhostScout.Settings.ps1')
. (Join-Path $PSScriptRoot 'GhostScout.Report.ps1')

# Everything the engine remembers between steps.
$global:GS = @{
    Version = '0.6.0'; Owner = $GsSettings.Owner; Build = 'GSB-PUBLIC02'; Copy = ''; Seal = ''; Root = ''; OuiPath = ''; Oui = $null; Sync = $null
    Log = [Collections.Generic.List[string]]::new()
    Scan = $null; Table = $null; Subnet = $null; IfIndex = 0
}

function Initialize-GhostScout([string]$Root, $Sync) {
    if (-not $IsWindows) { throw 'GhostScout runs on Windows.' }
    $full = [IO.Path]::GetFullPath($Root)
    $drive = if ($full -match '^[A-Za-z]:') { [IO.DriveInfo]::new($full.Substring(0, 2)) }
    if (-not $drive -or "$($drive.DriveType)" -eq 'Network' -or $full -match 'OneDrive|Dropbox|Google Drive|iCloud') {
        throw "Reports must stay in a local folder, not a network share or synced folder: $full"
    }
    New-Item -ItemType Directory -Path $full -Force | Out-Null
    $GS.Root = $full
    $GS.OuiPath = Join-Path $full 'oui.csv'
    $GS.Sync = $Sync
    # Clear anything readable left behind if the last run was closed early.
    Get-ChildItem -LiteralPath $full -File | Where-Object { $_.Name -match '^(view-.*\.html|capture-.*\.json(\.part|\.stop)?|selftest-.*\.txt)$' } |
        Remove-Item -Force -ErrorAction SilentlyContinue
    # This copy's own ID, made once per computer account.
    $idFile = Join-Path $full 'copy-id.txt'
    if (-not (Test-Path -LiteralPath $idFile)) { Set-Content -LiteralPath $idFile -Value (New-GsId 'GSC') -Encoding ascii }
    $GS.Copy = "$(Get-Content -LiteralPath $idFile -TotalCount 1)".Trim()
    $GS.Seal = Get-CodeSeal
    [bool](Import-VendorList)
}

#region ---------- Signature and report tracing ----------

function New-GsId([string]$Prefix) { "$Prefix-$([Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(5)))" }

function Get-CodeSeal {
    # SIGNED: every script still matches the owner's signature. MODIFIED: something was changed after signing.
    $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File)
    $status = @($files | ForEach-Object {
        $s = Get-AuthenticodeSignature -LiteralPath $_.FullName
        if ("$($s.Status)" -eq 'HashMismatch') { 'MODIFIED' }
        elseif ("$($s.Status)" -eq 'Valid' -and $s.SignerCertificate.Subject -eq $GsSettings.SigningCertificate) { 'SIGNED' }
        else { 'UNVERIFIED' }
    })
    foreach ($level in 'MODIFIED', 'UNVERIFIED') { if ($level -in $status) { return $level } }
    'SIGNED'
}

function Get-GsMark([string]$ReportId) {
    # The signature line that goes on every report.
    "GhostScout by $($GS.Owner) | report $ReportId | copy $($GS.Copy) | build $($GS.Build) | $($GS.Seal) | app (c) 2026 Jeff Jean Gilles"
}

function Get-GsInfo { [pscustomobject]@{ Owner = $GS.Owner; Version = $GS.Version; Build = $GS.Build; Copy = $GS.Copy; Seal = $GS.Seal; Types = @($TypeCategory.Keys) } }

function Register-GsReport([string]$ReportId, $Scan, [string]$Kind) {
    # A private list on this computer: which report went to which site, and when.
    [pscustomobject]@{
        ReportId = $ReportId; Made = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Kind = $Kind; Section = $Scan.Mode
        Client = $Scan.Client; Site = $Scan.Site; Computer = $env:COMPUTERNAME; User = $env:USERNAME; Copy = $GS.Copy
    } | Export-Csv -LiteralPath (Join-Path $GS.Root 'report-ids.csv') -Append -Encoding utf8
}

function Find-GsReport([string]$ReportId) {
    $want = $ReportId.Trim()
    $path = Join-Path $GS.Root 'report-ids.csv'
    $hit = if ($want -and (Test-Path -LiteralPath $path)) { @(Import-Csv -LiteralPath $path | Where-Object { $_.ReportId -eq $want })[0] }
    if ($hit) { "$($hit.ReportId): $($hit.Kind) for $($hit.Client), $($hit.Site), made $($hit.Made) on $($hit.Computer) by $($hit.User)" }
    else { 'This copy of GhostScout did not make a report with that ID.' }
}

#endregion

function Write-Step([string]$Text, [string]$Color = 'Gray') {
    $GS.Log.Add("$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')  $Text")
    if ($GS.Sync) { $GS.Sync.Queue.Enqueue([pscustomobject]@{ Text = $Text; Color = $Color }) }
}

function Set-GsProgress([string]$Text = '', [double]$Percent = 0) {
    if (-not $GS.Sync) { return }
    $GS.Sync.Status = $Text
    $GS.Sync.Percent = [math]::Min(100, $Percent)
    if ($Text -and $GS.Sync.Cancel) { throw 'Cancelled.' }
}

#region ---------- Settings you may want to read or change ----------

# TCP ports checked in Standard mode.
$PortNames = @{
    22 = 'SSH'; 23 = 'Telnet'; 53 = 'DNS'; 80 = 'HTTP'; 88 = 'Kerberos'; 389 = 'LDAP'; 443 = 'HTTPS'
    445 = 'SMB'; 554 = 'RTSP (camera)'; 631 = 'IPP (printer)'; 3389 = 'RDP'; 5060 = 'SIP (phone)'
    8080 = 'HTTP-alt'; 8443 = 'HTTPS-alt'; 9100 = 'Raw print'
    4343 = 'HTTPS admin'; 4433 = 'HTTPS admin'; 4443 = 'HTTPS admin'   # common moved ports for firewall logins
}

# Equipment you never want scanned. If one of these makers or ports is seen, active scanning stops.
# The list is yours to fill in, in GhostScout.Settings.ps1. An empty list matches nothing.
$RestrictedPattern = if ($GsSettings.RestrictedMakers) { $GsSettings.RestrictedMakers } else { '(?!)' }
$RestrictedPorts = if ($GsSettings.RestrictedPorts) { $GsSettings.RestrictedPorts } else { @{} }

$MaxStandardHosts   = 1022   # a /22
$MaxGovernmentHosts = 64

#endregion

#region ---------- Small helpers ----------

function Get-SafeName([string]$Name) {
    $n = ($Name -replace '[^\w \-\.]', '_').Trim(' ', '.')
    if ($n.Length -gt 60) { $n = $n.Substring(0, 60).Trim(' ', '.') }
    if (-not $n) { $n = 'unnamed' }
    $n
}

function Format-Mac([string]$Mac) {
    $hex = ($Mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($hex.Length -ne 12) { return '' }
    ($hex -split '(..)' | Where-Object { $_ }) -join '-'
}

function Test-DeviceMac([string]$Mac) {
    # True for a normal single-device MAC. An odd first byte means multicast or broadcast.
    if (-not $Mac -or $Mac -eq '00-00-00-00-00-00') { return $false }
    ([Convert]::ToInt32($Mac.Substring(0, 2), 16) % 2) -eq 0
}

function ConvertTo-IpNumber([string]$Ip) {
    $b = $Ip.Split('.')
    [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + [long]$b[3]
}

function ConvertFrom-IpNumber([long]$N) {
    '{0}.{1}.{2}.{3}' -f (($N -shr 24) -band 255), (($N -shr 16) -band 255), (($N -shr 8) -band 255), ($N -band 255)
}

function Test-Ipv4([string]$Ip) {
    $Ip -match '^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$'
}

function Get-SubnetInfo([string]$Ip, [int]$Prefix) {
    $size = [long][math]::Pow(2, 32 - $Prefix)
    $num = ConvertTo-IpNumber $Ip
    $net = $num - ($num % $size)
    [pscustomobject]@{
        Text  = "$(ConvertFrom-IpNumber $net)/$Prefix"
        First = $net + 1
        Last  = $net + $size - 2
        Count = [math]::Max(0, $size - 2)
    }
}

function Expand-IpList([string]$Text, $Subnet, [int]$Max) {
    # Accepts 10.0.0.5, 10.0.0.10-10.0.0.20 and 10.0.0.10-20, separated by commas.
    $all = [Collections.Generic.List[string]]::new()
    foreach ($part in ($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
        $ends = @($part -split '-' | ForEach-Object { $_.Trim() })
        if ($ends.Count -gt 2 -or -not (Test-Ipv4 $ends[0])) { throw "'$part' is not a valid address or range." }
        $from = $ends[0]
        $to = if ($ends.Count -eq 2) { $ends[1] } else { $from }
        if ($to -match '^\d{1,3}$') { $to = ($from -replace '\d+$', '') + $to }
        if (-not (Test-Ipv4 $to)) { throw "'$part' is not a valid address or range." }
        $a = ConvertTo-IpNumber $from
        $z = ConvertTo-IpNumber $to
        if ($z -lt $a) { throw "'$part' runs backwards." }
        if ($a -lt $Subnet.First -or $z -gt $Subnet.Last) { throw "'$part' is outside $($Subnet.Text), the network you are plugged into." }
        if (($z - $a + 1 + $all.Count) -gt $Max) { throw "That is more than $Max addresses. Use a smaller range." }
        for ($n = $a; $n -le $z; $n++) { $all.Add((ConvertFrom-IpNumber $n)) }
    }
    if ($all.Count -eq 0) { throw 'No addresses given.' }
    $all | Select-Object -Unique
}

function Get-Text([byte[]]$Bytes, [int]$Offset, [int]$Length) {
    if ($Length -le 0 -or $Offset + $Length -gt $Bytes.Length) { return '' }
    $t = [Text.Encoding]::UTF8.GetString($Bytes, $Offset, $Length)
    ($t -replace '[\x00-\x1F\x7F]+', ' ').Trim()
}

function Get-U16([byte[]]$Bytes, [int]$Offset) { [int]$Bytes[$Offset] * 256 + [int]$Bytes[$Offset + 1] }

function Get-MacAt([byte[]]$Bytes, [int]$Offset) { [BitConverter]::ToString($Bytes, $Offset, 6) }

function Get-IpAt([byte[]]$Bytes, [int]$Offset) {
    '{0}.{1}.{2}.{3}' -f $Bytes[$Offset], $Bytes[$Offset + 1], $Bytes[$Offset + 2], $Bytes[$Offset + 3]
}

#endregion

#region ---------- Vendor list (MAC address -> manufacturer) ----------

function Import-VendorList {
    if (-not (Test-Path -LiteralPath $GS.OuiPath)) { return $false }
    $table = @{}
    foreach ($row in (Import-Csv -LiteralPath $GS.OuiPath)) {
        if ($row.Assignment) { $table[$row.Assignment.ToUpper()] = $row.'Organization Name' }
    }
    if ($table.Count -lt 10000) { return $false }
    $GS.Oui = $table
    $true
}

function Get-Vendor([string]$Mac) {
    if (-not $Mac) { return '' }
    # The second hex digit being 2, 6, A or E means the address was made up locally (phones, some VMs).
    if ($Mac[1] -in '2', '6', 'A', 'E') { return '(private/random MAC)' }
    if (-not $GS.Oui) { return '' }
    [string]$GS.Oui[($Mac -replace '-', '').Substring(0, 6)]
}

function Update-VendorList {
    $url = 'https://standards-oui.ieee.org/oui/oui.csv'
    Write-Step "Downloading the public vendor list from $url"
    $tmp = "$($GS.OuiPath).new"
    try {
        Invoke-WebRequest -Uri $url -OutFile $tmp -TimeoutSec 120
        if (@(Get-Content -LiteralPath $tmp -TotalCount 1)[0] -notmatch 'Assignment') { throw 'the download is not the expected CSV file' }
        Move-Item -LiteralPath $tmp -Destination $GS.OuiPath -Force
        if (-not (Import-VendorList)) { throw 'the list looks incomplete' }
        Write-Step "Vendor list ready: $($GS.Oui.Count) entries." 'Green'
    }
    catch {
        Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue
        throw "Vendor list: $($_.Exception.Message). You can also download it in a browser and save it as $($GS.OuiPath)"
    }
    $true
}

#endregion

#region ---------- Device list ----------

function New-DeviceTable { [ordered]@{} }

function Add-Device($Table, [string]$Ip, [string]$Mac, [string]$Name, [string]$Source, [string]$Hint, [string]$Restricted) {
    if ($Mac -and -not (Test-DeviceMac $Mac)) { return }
    if ($Ip -in '0.0.0.0', '255.255.255.255') { $Ip = '' }
    if (-not $Ip -and -not $Mac) { return }

    $key = if ($Ip) { $Ip } else { $Mac }
    if ($Ip -and $Mac) {
        # Seen earlier by MAC only? Move that entry over to its IP.
        if ($Table.Contains($Mac)) {
            $old = $Table[$Mac]
            $Table.Remove($Mac)
            if (-not $Table.Contains($Ip)) { $old.IP = $Ip; $Table[$Ip] = $old }
            else { $Restricted = Join-Unique $old.Restricted $Restricted }
        }
        # Same IP with a different MAC: keep both, because it can mean a duplicate address.
        if ($Table.Contains($Ip) -and $Table[$Ip].MAC -and $Table[$Ip].MAC -ne $Mac) { $key = "$Ip|$Mac" }
    }
    if (-not $Ip) {
        # Only a MAC: use the entry that already has it.
        foreach ($k in @($Table.Keys)) { if ($Table[$k].MAC -eq $Mac) { $key = $k; break } }
    }
    if (-not $Table.Contains($key)) {
        $Table[$key] = [pscustomobject]@{
            Model = ''; Software = ''; Announces = ''; VLAN = ''
            Restricted = ''; IP = $Ip; MAC = ''; Vendor = ''; Name = ''; Type = ''; OpenPorts = ''; WebTitle = ''
            Certificate = ''; TTL = ''; Hint = ''; Sources = ''; PlugPoints = ''
        }
    }
    $d = $Table[$key]
    if ($Mac -and -not $d.MAC) { $d.MAC = $Mac; $d.Vendor = Get-Vendor $Mac }
    if ($Name -and -not $d.Name) { $d.Name = $Name }
    if ($Hint -and -not $d.Hint) { $d.Hint = $Hint }
    if ($Source) { $d.Sources = Join-Unique $d.Sources $Source }
    if ($Restricted) { $d.Restricted = Join-Unique $d.Restricted $Restricted }
}

function Join-Unique([string]$Existing, [string]$New) {
    @(($Existing -split '; ') + ($New -split '; ') | Where-Object { $_ } | Select-Object -Unique) -join '; '
}

function Get-RestrictedDevice($Table) {
    @($Table.Values | Where-Object { $_.Restricted -or ($_.Vendor -and $_.Vendor -match $RestrictedPattern) })
}

#endregion

#region ---------- What devices say about themselves ----------

function Read-DnsName([byte[]]$F, [int]$Base, [int]$At) {
    # A DNS name, following the shortcuts (pointers) that point back into the same packet.
    $labels = @(); $next = -1; $i = $At; $hops = 0
    while ($i -lt $F.Length) {
        $len = [int]$F[$i]
        if ($len -eq 0) { if ($next -lt 0) { $next = $i + 1 }; break }
        if ($len -ge 192) {
            if ($i + 1 -ge $F.Length) { break }
            if ($next -lt 0) { $next = $i + 2 }
            $i = $Base + ($len -band 63) * 256 + [int]$F[$i + 1]
            $hops++
            if ($hops -gt 10) { break }
            continue
        }
        if ($i + 1 + $len -gt $F.Length) { break }
        $labels += Get-Text $F ($i + 1) $len
        $i += 1 + $len
    }
    if ($next -lt 0) { throw 'Damaged name.' }
    [pscustomobject]@{ Name = $labels -join '.'; Next = $next }
}

$MdnsServices = @{
    '_googlecast' = 'Google Cast'; '_airplay' = 'AirPlay'; '_raop' = 'AirPlay audio'; '_ipp' = 'Printing'; '_ipps' = 'Printing'; '_printer' = 'Printing'
    '_pdl-datastream' = 'Printing'; '_uscan' = 'Scanner'; '_hap' = 'HomeKit'; '_matter' = 'Matter'; '_amzn-wplay' = 'Amazon media'; '_amzn-alexa' = 'Alexa'
    '_spotify-connect' = 'Spotify Connect'; '_sonos' = 'Sonos'; '_smb' = 'File sharing'; '_afpovertcp' = 'File sharing'; '_ssh' = 'SSH'; '_workstation' = 'Workstation'
    '_companion-link' = 'Apple device'; '_rdlink' = 'Apple device'; '_axis-video' = 'Axis camera'; '_androidtvremote2' = 'Android TV'; '_http' = 'Web page'
}

function Read-MdnsPacket([byte[]]$F, [int]$Base) {
    # Answers only. Questions say what a device is looking for, not what it is.
    if ($Base + 12 -gt $F.Length -or -not ($F[$Base + 2] -band 128)) { return $null }
    $questions = Get-U16 $F ($Base + 4)
    $records = (Get-U16 $F ($Base + 6)) + (Get-U16 $F ($Base + 8)) + (Get-U16 $F ($Base + 10))
    $i = $Base + 12
    for ($q = 0; $q -lt $questions; $q++) { $i = (Read-DnsName $F $Base $i).Next + 4 }
    $r = @{ Ips = @(); HostName = ''; Nick = ''; Model = ''; Services = '' }
    for ($k = 0; $k -lt [math]::Min($records, 60); $k++) {
        $n = Read-DnsName $F $Base $i
        $at = $n.Next
        if ($at + 10 -gt $F.Length) { break }
        $type = Get-U16 $F $at
        $len = Get-U16 $F ($at + 8)
        $data = $at + 10
        if ($data + $len -gt $F.Length) { break }
        if ($type -eq 1 -and $len -eq 4) {
            $r.Ips += Get-IpAt $F $data
            $hostName = $n.Name -replace '\.local$', ''
            # Skip machine-made names that are only a long ID.
            if (-not $r.HostName -and $hostName -notmatch '^[0-9a-fA-F-]{20,}$') { $r.HostName = $hostName }
        }
        foreach ($word in ($n.Name -split '\.')) { if ($MdnsServices[$word]) { $r.Services = Join-Unique $r.Services $MdnsServices[$word] } }
        if ($type -eq 16) {
            $p = $data
            while ($p -lt $data + $len) {
                $size = [int]$F[$p]
                $pair = (Get-Text $F ($p + 1) $size) -split '=', 2
                if ($pair.Count -eq 2 -and $pair[1]) {
                    if ($pair[0] -in 'fn', 'n' -and -not $r.Nick) { $r.Nick = $pair[1] }
                    elseif ($pair[0] -in 'md', 'model', 'ty', 'am' -and -not $r.Model) { $r.Model = $pair[1] }
                }
                $p += 1 + $size
            }
        }
        $i = $data + $len
    }
    [pscustomobject]$r
}

function Read-UbiquitiPacket([byte[]]$F, [int]$Start) {
    # Ubiquiti devices announce their name, model and firmware on UDP 10001.
    $r = @{ Name = ''; Model = ''; Software = '' }
    $i = $Start + 4
    while ($i + 3 -le $F.Length) {
        $type = [int]$F[$i]
        $len = Get-U16 $F ($i + 1)
        if ($i + 3 + $len -gt $F.Length) { break }
        $v = Get-Text $F ($i + 3) $len
        if ($v -match '^[\x20-\x7E]{2,}$') {
            if ($type -eq 0x0B) { $r.Name = $v }
            elseif ($type -in 0x14, 0x15, 0x0C -and -not $r.Model) { $r.Model = $v }
            elseif ($type -eq 0x03) { $r.Software = $v }
        }
        $i += 3 + $len
    }
    [pscustomobject]$r
}

function Read-SsdpText([string]$Text) {
    # A NOTIFY says what a device is. A search (M-SEARCH) only says what it wants, so only its software is used.
    $r = @{ Software = ''; Announces = '' }
    $tell = $Text -notmatch '^M-SEARCH'
    $field = if ($tell) { 'SERVER' } else { 'USER-AGENT' }
    if ($Text -match "(?im)^${field}:[ \t]*([^\r\n]{2,100})") { $r.Software = $Matches[1].Trim() }
    if ($tell -and $Text -match '(?im)^(NT|ST|USN):') {
        foreach ($k in @(@('roku:', 'Roku'), @('MediaRenderer', 'Media player'), @('MediaServer', 'Media server'), @('dial-multiscreen', 'Casting (DIAL)'), @('InternetGatewayDevice', 'Router'), @('device:Printer', 'Printing'), @('ZonePlayer', 'Sonos'), @('WFADevice', 'Wi-Fi setup (WPS)'))) {
            if ($Text -match [regex]::Escape($k[0])) { $r.Announces = Join-Unique $r.Announces $k[1] }
        }
    }
    [pscustomobject]$r
}

function Read-NetbiosName([byte[]]$F, [int]$Start) {
    # The sender's computer name from a NetBIOS datagram (UDP 138). Each letter is stored as two.
    if ($Start + 47 -gt $F.Length -or $F[$Start] -notin 0x10, 0x11, 0x12 -or $F[$Start + 14] -ne 0x20) { return '' }
    $name = ''
    for ($i = 0; $i -lt 15; $i++) { $name += [char](([int]$F[$Start + 15 + 2 * $i] - 65) * 16 + ([int]$F[$Start + 16 + 2 * $i] - 65)) }
    $name = $name.Trim()
    if ($name -match '^[\w-]{1,15}$') { $name } else { '' }
}

function Set-DeviceFact($Table, [string]$Ip, [string]$Mac, $Facts) {
    # Fills blanks only. Nothing already known is replaced.
    $d = if ($Table.Contains("$Ip|$Mac")) { $Table["$Ip|$Mac"] } elseif ($Table.Contains($Ip)) { $Table[$Ip] }
    if (-not $d) { return }
    foreach ($f in 'Name', 'Model', 'Software', 'VLAN') { if ($Facts[$f] -and -not $d.$f) { $d.$f = "$($Facts[$f])" } }
    if ($Facts.Announces) { $d.Announces = Join-Unique $d.Announces $Facts.Announces }
}

#endregion

#region ---------- Reading captured frames ----------

function Read-LldpFrame([byte[]]$F, [int]$Start) {
    $r = [ordered]@{ Protocol = 'LLDP'; Name = ''; Port = ''; PortDescription = ''; VLAN = ''; Address = ''; Model = ''; ChassisMac = ''; Capabilities = '' }
    $i = $Start
    while ($i + 2 -le $F.Length) {
        $h = Get-U16 $F $i
        $type = $h -shr 9
        $len = $h -band 511
        $v = $i + 2
        if ($type -eq 0 -or $v + $len -gt $F.Length) { break }
        switch ($type) {
            1 { if ($len -eq 7 -and $F[$v] -eq 4) { $r.ChassisMac = Get-MacAt $F ($v + 1) } }
            2 { if ($len -ge 2) { $r.Port = if ($F[$v] -eq 3 -and $len -eq 7) { Get-MacAt $F ($v + 1) } else { Get-Text $F ($v + 1) ($len - 1) } } }
            4 { $r.PortDescription = Get-Text $F $v $len }
            5 { $r.Name = Get-Text $F $v $len }
            6 { $r.Model = Get-Text $F $v $len }
            7 {
                if ($len -ge 4) {
                    $on = Get-U16 $F ($v + 2)
                    $r.Capabilities = @($(if ($on -band 4) { 'Switch' }), $(if ($on -band 8) { 'Access point' }), $(if ($on -band 16) { 'Router' }), $(if ($on -band 32) { 'Desk phone' }) | Where-Object { $_ }) -join ', '
                }
            }
            8 { if ($len -ge 6 -and $F[$v] -eq 5 -and $F[$v + 1] -eq 1) { $r.Address = Get-IpAt $F ($v + 2) } }
            127 {
                # 00-80-C2 subtype 1 = the port's untagged VLAN
                if ($len -ge 6 -and $F[$v] -eq 0 -and $F[$v + 1] -eq 0x80 -and $F[$v + 2] -eq 0xC2 -and $F[$v + 3] -eq 1) {
                    $r.VLAN = [string](Get-U16 $F ($v + 4))
                }
            }
        }
        $i = $v + $len
    }
    [pscustomobject]$r
}

function Read-CdpFrame([byte[]]$F) {
    $r = [ordered]@{ Protocol = 'CDP'; Name = ''; Port = ''; PortDescription = ''; VLAN = ''; Address = ''; Model = ''; ChassisMac = (Get-MacAt $F 6) }
    $i = 26   # 14 Ethernet + 8 LLC/SNAP + 4 CDP header
    while ($i + 4 -le $F.Length) {
        $type = Get-U16 $F $i
        $len = Get-U16 $F ($i + 2)
        if ($len -lt 4 -or $i + $len -gt $F.Length) { break }
        $v = $i + 4
        $n = $len - 4
        switch ($type) {
            1  { $r.Name = Get-Text $F $v $n }
            # Address list: count(4), protocol type(1), protocol length(1), protocol(1), address length(2), address
            2  { if ($n -ge 13 -and $F[$v + 6] -eq 0xCC) { $r.Address = Get-IpAt $F ($v + 9) } }
            3  { $r.Port = Get-Text $F $v $n }
            6  { $r.Model = Get-Text $F $v $n }
            10 { if ($n -ge 2) { $r.VLAN = [string](Get-U16 $F $v) } }
        }
        $i += $len
    }
    [pscustomobject]$r
}

function Read-DhcpPacket([byte[]]$F, [int]$Start) {
    # $Start = first byte of the DHCP message
    if ($Start + 240 -gt $F.Length) { return $null }
    $r = [ordered]@{ IsReply = ($F[$Start] -eq 2); Mac = (Get-MacAt $F ($Start + 28)); Name = ''; VendorClass = ''; RequestedIp = '' }
    $messageType = 0
    $i = $Start + 240
    while ($i + 1 -lt $F.Length -and $F[$i] -ne 255) {
        if ($F[$i] -eq 0) { $i++; continue }
        $code = [int]$F[$i]
        $len = [int]$F[$i + 1]
        if ($i + 2 + $len -gt $F.Length) { break }
        if ($code -eq 53 -and $len -eq 1) { $messageType = [int]$F[$i + 2] }
        elseif ($code -eq 12) { $r.Name = Get-Text $F ($i + 2) $len }
        elseif ($code -eq 60) { $r.VendorClass = Get-Text $F ($i + 2) $len }
        elseif ($code -eq 50 -and $len -eq 4) { $r.RequestedIp = Get-IpAt $F ($i + 2) }
        $i += 2 + $len
    }
    # Only a DHCP Request (3) is a real claim. A Discover often asks for an address from another network.
    if ($messageType -ne 3) { $r.RequestedIp = '' }
    [pscustomobject]$r
}

function Get-RestrictedProtocol([int]$SourcePort, [int]$TargetPort) {
    # A port from your own never-scan list, on either side of the conversation.
    if ($RestrictedPorts[$TargetPort]) { return $RestrictedPorts[$TargetPort] }
    if ($RestrictedPorts[$SourcePort]) { return $RestrictedPorts[$SourcePort] }
    ''
}

function Read-Frames([string[]]$Frames, $Table, [string]$OwnMac) {
    $switches = [ordered]@{}
    $dhcpServers = [ordered]@{}
    $facts = [Collections.Generic.List[object]]::new()
    foreach ($b64 in $Frames) {
        try {
            [byte[]]$f = [Convert]::FromBase64String($b64)
            if ($f.Length -lt 22) { continue }
            $src = Get-MacAt $f 6
            if ($src -eq $OwnMac) { continue }
            $type = Get-U16 $f 12
            $p = 14
            $vlan = ''
            if ($type -eq 0x8100) { $vlan = [string]((Get-U16 $f 14) -band 4095); $type = Get-U16 $f 16; $p = 18 }

            if ($type -eq 0x88CC) {
                $s = Read-LldpFrame $f $p
                $switches["LLDP|$($s.ChassisMac)|$($s.Name)|$($s.Port)"] = $s
            }
            elseif ($type -le 1500 -and $f[14] -eq 0xAA -and $f[15] -eq 0xAA -and (Get-U16 $f 20) -eq 0x2000) {
                $s = Read-CdpFrame $f
                $switches["CDP|$($s.Name)|$($s.Port)"] = $s
            }
            elseif ($type -eq 0x0806 -and $f.Length -ge $p + 28) {
                Add-Device $Table (Get-IpAt $f ($p + 14)) (Get-MacAt $f ($p + 8)) '' 'Heard: ARP' ''
                Set-DeviceFact $Table (Get-IpAt $f ($p + 14)) (Get-MacAt $f ($p + 8)) @{ VLAN = $vlan }
            }
            elseif ($type -eq 0x0800 -and $f.Length -ge $p + 28 -and $f[$p + 9] -eq 17) {
                $ihl = ($f[$p] -band 15) * 4
                $udp = $p + $ihl
                if ($f.Length -lt $udp + 8) { continue }
                $srcIp = Get-IpAt $f ($p + 12)
                $sport = Get-U16 $f $udp
                $dport = Get-U16 $f ($udp + 2)
                if ($dport -eq 67 -or $dport -eq 68) {
                    $dh = Read-DhcpPacket $f ($udp + 8)
                    if (-not $dh) { continue }
                    if ($dh.IsReply) { $dhcpServers[$srcIp] = $src }
                    else { Add-Device $Table $dh.RequestedIp $dh.Mac $dh.Name 'Heard: DHCP request' $dh.VendorClass }
                }
                else {
                    $proto = [string](Get-RestrictedProtocol $sport $dport)
                    $what = if ($proto) { $proto } else { switch ($dport) { 137 { 'NetBIOS' } 138 { 'NetBIOS' } 5353 { 'mDNS' } 1900 { 'SSDP' } default { "UDP $dport" } } }
                    Add-Device $Table $srcIp $src '' "Heard: $what" '' $proto
                    $body = $udp + 8
                    $fact = @{ VLAN = $vlan }
                    if ($dport -eq 5353) {
                        $m = Read-MdnsPacket $f $body
                        if ($m) { $facts.Add([pscustomobject]@{ Ip = $srcIp; Mac = $src; Ips = @($m.Ips); Data = @{ Name = $(if ($m.Nick) { $m.Nick } else { $m.HostName }); Model = $m.Model; Announces = $m.Services } }) }
                    }
                    elseif ($dport -eq 10001 -or $sport -eq 10001) { $u = Read-UbiquitiPacket $f $body; $fact.Name = $u.Name; $fact.Model = $u.Model; $fact.Software = $u.Software }
                    elseif ($dport -eq 138) { $fact.Name = Read-NetbiosName $f $body }
                    elseif ($dport -eq 1900) { $ssdp = Read-SsdpText ([Text.Encoding]::ASCII.GetString($f, $body, $f.Length - $body)); $fact.Software = $ssdp.Software; $fact.Announces = $ssdp.Announces }
                    Set-DeviceFact $Table $srcIp $src $fact
                }
            }
        }
        catch { Write-Verbose "Skipped a damaged frame: $($_.Exception.Message)" }
    }
    # A router can repeat other devices' mDNS, so an answer is only credited to the address inside it.
    $many = @($Table.Values | Where-Object { $_.MAC } | Group-Object MAC | Where-Object { $_.Count -gt 1 } | ForEach-Object { $_.Name })
    foreach ($x in $facts) {
        if ($x.Ip -in $x.Ips) { Set-DeviceFact $Table $x.Ip $x.Mac $x.Data }
        elseif ($x.Ips.Count -eq 1) { Add-Device $Table $x.Ips[0] '' '' 'Heard: mDNS (relayed)' ''; Set-DeviceFact $Table $x.Ips[0] '' $x.Data }
        elseif ($x.Ips.Count -eq 0 -and $x.Mac -notin $many) { Set-DeviceFact $Table $x.Ip $x.Mac $x.Data }
    }
    [pscustomobject]@{
        Switches    = @($switches.Values)
        DhcpServers = @($dhcpServers.Keys | ForEach-Object { "$_ ($($dhcpServers[$_]))" })
    }
}

function Invoke-Listen([int]$InterfaceIndex, [int]$Seconds) {
    # Starts GhostScout.Listen.ps1 as administrator and waits for the file it writes.
    $nothing = [pscustomobject]@{ Frames = @(); Senders = @(); Foreign = 0; Ok = $false }
    $file = Join-Path $GS.Root "capture-$([guid]::NewGuid()).json"
    $exe = (Get-Command pwsh.exe -CommandType Application | Select-Object -First 1).Source
    $script = Join-Path $PSScriptRoot 'GhostScout.Listen.ps1'
    $argLine = '-NoProfile -File "{0}" -IfIndex {1} -Seconds {2} -OutFile "{3}"' -f $script, $InterfaceIndex, $Seconds, $file
    try { Start-Process -FilePath $exe -ArgumentList $argLine -Verb RunAs -WindowStyle Hidden }
    catch {
        Write-Step "Listening skipped, because Windows permission was not given. Carrying on with what this computer already knows." 'Yellow'
        return $nothing
    }
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        $stopping = $false
        while (-not (Test-Path -LiteralPath $file)) {
            $t = [int]$clock.Elapsed.TotalSeconds
            if ($t -gt $Seconds + 300) { Write-Step 'Listening failed: the administrator step did not answer.' 'Yellow'; return $nothing }
            if ($GS.Sync -and $GS.Sync.Cancel -and -not $stopping) {
                # First Stop ends the listening early and keeps what was heard. A second Stop cancels the scan.
                New-Item -ItemType File -Path "$file.stop" -Force | Out-Null
                $GS.Sync.Cancel = $false
                $stopping = $true
                Write-Step 'Stopped listening early. Keeping what was heard. Press Stop again to cancel the scan.' 'Yellow'
            }
            $text = if ($stopping -or $t -ge $Seconds) { 'Sorting what was heard' } else { "Listening, sending nothing: $t of $Seconds seconds" }
            Set-GsProgress $text (100 * $t / $Seconds)
            Start-Sleep -Milliseconds 400
        }
        $r = Get-Content -LiteralPath $file -Raw | ConvertFrom-Json
        if (-not $r.Ok) { Write-Step "Listening failed: $($r.Error)" 'Yellow'; return $nothing }
        Write-Step "Listened and heard $(@($r.Frames).Count) different announcements and $(@($r.Senders).Count) kinds of traffic."
        if ($r.Note) { Write-Step "The traffic part did not run: $($r.Note)" 'Yellow' }
        return $r
    }
    finally {
        Remove-Item -LiteralPath $file, "$file.stop" -Force -ErrorAction SilentlyContinue
    }
}

function Test-PrivateIp([string]$Ip) { $Ip -match '^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)' -and (Test-Ipv4 $Ip) }

function Read-Senders([string[]]$Senders, $Table, [string]$OwnMac, $Subnet) {
    # Adds every device that was seen sending, with the service it offers or uses.
    $rows = @(foreach ($line in $Senders) {
        $x = $line -split '\|'
        if ($x.Count -eq 6 -and $x[1] -ne $OwnMac) { [pscustomobject]@{ Role = $x[0]; Mac = $x[1]; Ip = $x[2]; Port = $x[3]; Proto = $x[4]; Vlan = $x[5] } }
    })
    # A router passes on traffic for other networks with its own MAC, so that MAC is not the sender's.
    $ipCount = @{}
    foreach ($g in ($rows | Where-Object { $_.Ip } | Group-Object Mac)) { $ipCount[$g.Name] = @($g.Group.Ip | Select-Object -Unique).Count }
    foreach ($x in $rows) {
        if (-not (Test-PrivateIp $x.Ip)) { continue }
        $local = $false
        if ($Subnet) { $n = ConvertTo-IpNumber $x.Ip; $local = $n -ge $Subnet.First -and $n -le $Subnet.Last }
        $mac = if ($local -or $ipCount[$x.Mac] -eq 1) { $x.Mac } else { '' }
        $control = if ($x.Port) { $RestrictedPorts[[int]$x.Port] }
        $restricted = if ($control -and $x.Role -eq 'C') { "$control client" } else { "$control" }
        Add-Device $Table $x.Ip $mac '' 'Heard: traffic' '' $restricted
        $service = ''
        if ($x.Role -eq 'S' -and $x.Port -and -not $control) {
            if ($PortNames[[int]$x.Port]) { $service = "$($PortNames[[int]$x.Port]) in use" } elseif ([int]$x.Port -lt 1024) { "$($x.Proto) $($x.Port)" | ForEach-Object { $service = "$_ in use" } }
        }
        Set-DeviceFact $Table $x.Ip $mac @{ VLAN = $x.Vlan; Announces = $service }
    }
}

#endregion

#region ---------- Active steps (only after confirmation) ----------

function Add-Neighbors($Table, [int]$InterfaceIndex, $Subnet) {
    # Reads the ARP table Windows already has. Sends nothing.
    Get-NetNeighbor -InterfaceIndex $InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
        Where-Object { "$($_.State)" -notin 'Unreachable', 'Incomplete' } | ForEach-Object {
            $mac = Format-Mac $_.LinkLayerAddress
            if ($mac -and (Test-DeviceMac $mac)) {
                $n = ConvertTo-IpNumber $_.IPAddress
                if ($n -ge $Subnet.First -and $n -le $Subnet.Last) { Add-Device $Table $_.IPAddress $mac '' 'ARP table' '' }
            }
        }
}

function Test-RestrictedStop($Table) {
    $hits = Get-RestrictedDevice $Table
    if ($hits.Count -eq 0) { return $false }
    foreach ($h in $hits) { Write-Step "Restricted equipment: $($h.IP) $($h.MAC) $($h.Vendor) $($h.Restricted)" 'Red' }
    Write-Step 'Active scanning stopped.' 'Red'
    $true
}

function Invoke-PingSweep([string[]]$Ips, $Table, [int]$InterfaceIndex, $Subnet, [int]$BatchSize, [int]$PauseMs) {
    # Returns $true if it finished, $false if restricted equipment stopped it.
    $done = 0
    for ($i = 0; $i -lt $Ips.Count; $i += $BatchSize) {
        $batch = @($Ips[$i..([math]::Min($i + $BatchSize, $Ips.Count) - 1)])
        $jobs = @(foreach ($ip in $batch) {
            $p = [Net.NetworkInformation.Ping]::new()
            [pscustomobject]@{ Ip = $ip; Ping = $p; Task = $p.SendPingAsync($ip, 700) }
        })
        try { [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($jobs.Task)) } catch { }
        foreach ($j in $jobs) {
            if ("$($j.Task.Status)" -eq 'RanToCompletion' -and "$($j.Task.Result.Status)" -eq 'Success') {
                Add-Device $Table $j.Ip '' '' 'Ping' ''
                if ($j.Task.Result.Options) { $Table[$j.Ip].TTL = [string]$j.Task.Result.Options.Ttl }
            }
            $j.Ping.Dispose()
        }
        Add-Neighbors $Table $InterfaceIndex $Subnet
        $done += $batch.Count
        Set-GsProgress "Pinging $done of $($Ips.Count)" (100 * $done / $Ips.Count)
        if (Test-RestrictedStop $Table) { Set-GsProgress; return $false }
        if ($PauseMs) { Start-Sleep -Milliseconds $PauseMs }
    }
    Set-GsProgress
    $true
}

function Get-OpenPort([string]$Ip) {
    $tries = @(foreach ($port in ($PortNames.Keys | Sort-Object)) {
        $c = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
        [pscustomobject]@{ Port = [int]$port; Client = $c; Task = $c.ConnectAsync($Ip, [int]$port) }
    })
    try { [void][Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($tries.Task), 900) } catch { }
    foreach ($t in $tries) {
        if ("$($t.Task.Status)" -eq 'RanToCompletion') { $t.Port }
        $t.Client.Dispose()
    }
}

function Get-WebTitle([string]$Ip, [int]$Port, [string]$Scheme) {
    # One page request, no login, no Windows credentials, and it never follows a link to another host.
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseProxy = $false
    $handler.UseDefaultCredentials = $false
    $handler.ServerCertificateCustomValidationCallback = [Net.Http.HttpClientHandler]::DangerousAcceptAnyServerCertificateValidator
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [timespan]::FromSeconds(4)
    $client.MaxResponseContentBufferSize = 524288
    try {
        $uri = [uri]"${Scheme}://${Ip}:${Port}/"
        for ($hop = 0; $hop -lt 4; $hop++) {
            $resp = $client.GetAsync($uri).GetAwaiter().GetResult()
            $next = $resp.Headers.Location
            if ([int]$resp.StatusCode -ge 300 -and [int]$resp.StatusCode -lt 400 -and $next) {
                if (-not $next.IsAbsoluteUri) { $next = [uri]::new($uri, $next) }
                if ($next.Host -ne $Ip) { return '' }
                $uri = $next
                continue
            }
            $body = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
            $title = ''
            if ($body -match '(?is)<title[^>]*>(.*?)</title>') { $title = [Net.WebUtility]::HtmlDecode($Matches[1]) }
            if (-not $title.Trim()) { $title = "$($resp.Headers.Server)" }
            $title = ($title -replace '\s+', ' ').Trim()
            if ($title.Length -gt 120) { $title = $title.Substring(0, 120) }
            return $title
        }
        ''
    }
    catch { '' }
    finally { $client.Dispose() }
}

function Get-CertificateText([string]$Ip, [int]$Port) {
    $tcp = [Net.Sockets.TcpClient]::new()
    $ssl = $null
    try {
        if (-not $tcp.ConnectAsync($Ip, $Port).Wait(1500)) { return '' }
        $tcp.ReceiveTimeout = 3000
        $tcp.SendTimeout = 3000
        $ssl = [Net.Security.SslStream]::new($tcp.GetStream(), $false, { $true })
        $ssl.AuthenticateAsClient($Ip)
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]$ssl.RemoteCertificate
        "$($cert.Subject), expires $($cert.NotAfter.ToString('yyyy-MM-dd'))"
    }
    catch { '' }
    finally {
        if ($ssl) { $ssl.Dispose() }
        $tcp.Dispose()
    }
}

function Get-ReverseName([string]$Ip) {
    try {
        $t = [Net.Dns]::GetHostEntryAsync($Ip)
        if ($t.Wait(1500) -and $t.Result.HostName -ne $Ip) { return $t.Result.HostName }
    }
    catch { }
    ''
}

function Get-SshBanner([string]$Ip) {
    # An SSH server introduces itself as soon as you connect. Nothing is sent and no login is tried.
    $tcp = [Net.Sockets.TcpClient]::new()
    try {
        if (-not $tcp.ConnectAsync($Ip, 22).Wait(1500)) { return '' }
        $tcp.ReceiveTimeout = 1500
        $buffer = [byte[]]::new(255)
        $n = $tcp.GetStream().Read($buffer, 0, 255)
        $text = (Get-Text $buffer 0 $n)
        if ($text -match '^SSH-[\d.]+-(\S.{0,80})') { $Matches[1].Trim() } else { '' }
    }
    catch { '' }
    finally { $tcp.Dispose() }
}

function Select-CheckTarget($Table, [string[]]$Targets) {
    # Only addresses inside the range you confirmed. Devices merely overheard on other VLANs are never touched.
    $ok = [Collections.Generic.HashSet[string]]::new([string[]]@($Targets))
    @($Table.Values | Where-Object { $_.IP -and $ok.Contains($_.IP) })
}

function Invoke-DeviceChecks($Table, [string[]]$Targets) {
    $list = @(Select-CheckTarget $Table $Targets)
    # Names of overheard devices are asked from this network's own DNS server, not from the devices.
    foreach ($d in @($Table.Values | Where-Object { $_.IP -and -not $_.Name })) {
        Set-GsProgress "Looking up names: $($d.IP)" 0
        $d.Name = Get-ReverseName $d.IP
    }
    $n = 0
    foreach ($d in $list) {
        $n++
        Set-GsProgress "Identifying $($d.IP) ($n of $($list.Count))" (100 * $n / $list.Count)
        $open = @(Get-OpenPort $d.IP)
        $d.OpenPorts = @($open | ForEach-Object { "$_ $($PortNames[[int]$_])" }) -join '; '
        foreach ($w in @(@(443, 'https'), @(80, 'http'), @(4343, 'https'), @(4433, 'https'), @(4443, 'https'), @(8443, 'https'), @(8080, 'http'))) {
            if ($w[0] -in $open -and -not $d.WebTitle) { $d.WebTitle = Get-WebTitle $d.IP $w[0] $w[1] }
        }
        if (22 -in $open -and -not $d.Software) { $d.Software = Get-SshBanner $d.IP }
        foreach ($p in 443, 4343, 4433, 4443, 8443) {
            if ($p -in $open -and -not $d.Certificate) { $d.Certificate = Get-CertificateText $d.IP $p }
        }
    }
    Set-GsProgress
}

#endregion

#region ---------- Saving, encrypting and reading scans ----------

function Get-ReportCertificate {
    $find = {
        Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=GhostScout Reports' -and $_.HasPrivateKey } |
            Sort-Object NotAfter -Descending | Select-Object -First 1
    }
    $cert = & $find
    if (-not $cert) {
        New-SelfSignedCertificate -Subject 'CN=GhostScout Reports' -Type DocumentEncryptionCert `
            -KeyUsage KeyEncipherment, DataEncipherment -KeyLength 3072 `
            -CertStoreLocation 'Cert:\CurrentUser\My' -NotAfter (Get-Date).AddYears(5) | Out-Null
        $cert = & $find
        if (-not $cert) { throw 'Could not create the report encryption certificate.' }
        Write-Step 'Created the certificate that encrypts Government reports (CN=GhostScout Reports).' 'Yellow'
        Write-Step 'Back it up (see README). Without it, encrypted reports cannot be opened again.' 'Yellow'
    }
    $cert
}

function Get-SiteFolder([string]$Mode, [string]$Client, [string]$Site) {
    Join-Path $GS.Root 'Reports' $Mode (Get-SafeName $Client) (Get-SafeName $Site)
}

function Save-Scan($Scan) {
    $folder = Get-SiteFolder $Scan.Mode $Scan.Client $Scan.Site
    [void](Add-GsClient $Scan.Client $Scan.Site $Scan.Mode $(if ($Scan.Sensitive -eq 'Yes') { 'Yes' } else { '' }))
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
    $base = Join-Path $folder "scan-$(Get-Date -Format 'yyyyMMdd-HHmmss')-$(Get-SafeName $Scan.PlugPoint)"
    $json = $Scan | ConvertTo-Json -Depth 8
    if ($Scan.Mode -eq 'Government') {
        $cert = Get-ReportCertificate
        # Encrypted in memory first, so readable data never touches the disk.
        $locked = Protect-CmsMessage -Content $json -To $cert.Thumbprint
        Set-Content -LiteralPath "$base.json.cms" -Value $locked -Encoding ascii
    }
    else {
        New-Item -ItemType Directory -Path (Join-Path $folder 'Photos') -Force | Out-Null
        Set-Content -LiteralPath "$base.json" -Value $json -Encoding utf8
    }
    $folder
}

function Read-SiteScans([string]$Folder) {
    foreach ($f in (Get-ChildItem -LiteralPath $Folder -File | Where-Object { $_.Name -match '^scan-.*\.json(\.cms)?$' } | Sort-Object Name)) {
        if ($f.Name -like '*.cms') { Unprotect-CmsMessage -Content (Get-Content -LiteralPath $f.FullName -Raw) | ConvertFrom-Json }
        else { Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json }
    }
}

#endregion

#region ---------- What the window calls ----------

function New-Scan([string]$Mode, [string]$Client, [string]$Site, [string]$PlugPoint) {
    [pscustomobject]@{
        Tool = "GhostScout $($GS.Version) by $($GS.Owner)"; Copy = $GS.Copy; Build = $GS.Build; Mode = $Mode; Client = $Client; Site = $Site; PlugPoint = $PlugPoint
        Sensitive = ''; Approver = ''; Ticket = ''; WhatRan = ''; Mirror = $false
        Started = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'); Finished = ''
        Connection = [pscustomobject]@{ Adapter = ''; IP = ''; Subnet = ''; MAC = ''; Gateway = ''; DNS = ''; DHCP = ''; Domain = ''; Speed = ''; PublicIP = '' }
        Switches = @(); DhcpServers = @(); Devices = @(); Log = @()
    }
}

function Get-ScanBlock([string]$Sensitive, [bool]$HasSubnet, [bool]$HasVendors, [int]$Restricted) {
    # The one place that decides whether active scanning is allowed. Empty text means yes.
    if ($Sensitive -ne 'No') { return 'Restricted equipment is possible, so active scanning is locked off.' }
    if (-not $HasSubnet) { return 'There is no usable address on this port, so there is nothing to scan.' }
    if (-not $HasVendors) { return 'The vendor list is missing, so equipment on your never-scan list cannot be recognized. Download it under TOOLS.' }
    if ($Restricted -gt 0) { return 'Restricted equipment was heard on this network, so active scanning is locked off.' }
    ''
}

function Get-CurrentBlock {
    Get-ScanBlock $GS.Scan.Sensitive ([bool]$GS.Subnet) ([bool]$GS.Oui) (@(Get-RestrictedDevice $GS.Table).Count)
}

function Start-GsScan {
    # Step 1: read this computer's connection and listen. Sends nothing.
    param([string]$Mode, [string]$Client, [string]$Site, [string]$PlugPoint, [string]$Sensitive,
          [string]$Approver, [string]$Ticket, [bool]$SensitiveConfirmed, [int]$IfIndex, [int]$Seconds = 80)

    if ($Mode -notin 'Standard', 'Government') { throw 'Pick Standard or Government.' }
    if (-not ($Client.Trim() -and $Site.Trim() -and $PlugPoint.Trim())) { throw 'Client, site and plug point are required.' }
    if ($Sensitive -notin 'Yes', 'No', 'Not sure') { throw 'Answer the restricted equipment question.' }
    $government = $Mode -eq 'Government'
    if ($government -and -not ($Approver.Trim() -and $Ticket.Trim())) { throw 'Government scans need an approver and a ticket number.' }

    $known = @(Get-GsClient | Where-Object { $_.Client -eq $Client.Trim() })
    if (-not $government -and @($known | Where-Object { $_.Section -eq 'Government' }).Count) { throw "$($Client.Trim()) is on the Government list. Switch to Government mode." }
    if ($Sensitive -eq 'No' -and -not $SensitiveConfirmed -and ($government -or @($known | Where-Object { $_.Sensitive -eq 'Yes' }).Count)) {
        throw 'This client may have restricted equipment. A "No" has to be confirmed first.'
    }

    $GS.Log.Clear()
    $GS.Subnet = $null
    $GS.Table = New-DeviceTable
    $GS.IfIndex = $IfIndex
    if ($government) { Get-ReportCertificate | Out-Null }   # make sure it can be encrypted before any work is done

    $scan = New-Scan $Mode ($Client.Trim()) ($Site.Trim()) ($PlugPoint.Trim())
    $scan.Sensitive = $Sensitive
    $scan.Approver = $Approver.Trim()
    $scan.Ticket = $Ticket.Trim()
    $GS.Scan = $scan
    Write-Step "$Mode scan: $($scan.Client), $($scan.Site), $($scan.PlugPoint). Restricted equipment possible: $Sensitive.$(if ($SensitiveConfirmed) { ' Confirmed as a separate network with no restricted equipment.' })"

    Set-GsProgress 'Reading this connection' 0
    $adapter = Get-NetAdapter -InterfaceIndex $IfIndex
    $cfg = Get-CimInstance Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex=$IfIndex"
    $addr = @(Get-NetIPAddress -InterfaceIndex $IfIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)[0]
    $con = $scan.Connection
    $con.Adapter = $adapter.InterfaceDescription
    $con.MAC = Format-Mac $adapter.MacAddress
    $con.Speed = "$($adapter.LinkSpeed)"
    $con.Gateway = @($cfg.DefaultIPGateway | Where-Object { $_ -and (Test-Ipv4 $_) }) -join '; '
    $con.DNS = @($cfg.DNSServerSearchOrder) -join '; '
    $con.DHCP = if ($cfg.DHCPEnabled) { "$($cfg.DHCPServer)" } else { 'Static address' }
    $con.Domain = "$($cfg.DNSDomain)"
    $con | Add-Member -NotePropertyName Computer -NotePropertyValue $env:COMPUTERNAME -Force
    if ($addr) {
        $con.IP = $addr.IPAddress
        $info = Get-SubnetInfo $addr.IPAddress $addr.PrefixLength
        $con.Subnet = $info.Text
        if ($addr.IPAddress -like '169.254.*') { Write-Step 'No DHCP answer on this port (169.254 address).' 'Yellow' }
        elseif ($info.Count -gt 0) { $GS.Subnet = $info }
    }
    Write-Step "Connected on $($adapter.Name): $($con.IP), network $($con.Subnet), gateway $($con.Gateway)."

    $audio = Invoke-Listen $IfIndex $Seconds
    $heard = Read-Frames @($audio.Frames) $GS.Table $con.MAC
    Read-Senders @($audio.Senders) $GS.Table $con.MAC $GS.Subnet
    $scan.Switches = @($heard.Switches)
    $scan.DhcpServers = @($heard.DhcpServers)
    $scan.WhatRan = if ($audio.Ok) { 'Listened' } else { 'Read this computer only' }
    $scan.Mirror = $audio.Foreign -gt 200
    if ($scan.Mirror) { Write-Step 'This port sees traffic between other devices, like a mirror port does. Coverage is much better here.' 'Green' }
    elseif ($audio.Ok) { Write-Step 'This is a normal port, so only announcements and broadcasts can be heard. A mirror port on the switch would show every active device.' }
    foreach ($s in $scan.Switches) { Write-Step "Switch: $($s.Name) port $($s.Port) VLAN $($s.VLAN) ($($s.Protocol))" 'Green' }
    if ($scan.Switches.Count -eq 0) { Write-Step 'No switch announced itself.' }
    if ($scan.DhcpServers.Count -gt 1) { Write-Step "More than one DHCP server answered: $($scan.DhcpServers -join ', ')" 'Yellow' }
    if ($GS.Subnet) { Add-Neighbors $GS.Table $IfIndex $GS.Subnet }
    Write-Step "Devices known from listening: $($GS.Table.Count)."

    $block = Get-CurrentBlock
    if ($block) { Write-Step $block 'Yellow' }
    Set-GsProgress
    $range = if ($GS.Subnet -and -not $government -and $GS.Subnet.Count -le $MaxStandardHosts) {
        "$(ConvertFrom-IpNumber $GS.Subnet.First)-$(ConvertFrom-IpNumber $GS.Subnet.Last)"
    } else { '' }
    [pscustomobject]@{
        Block = $block; Mode = $Mode; Subnet = $con.Subnet; Range = $range
        Max = if ($government) { $MaxGovernmentHosts } else { $MaxStandardHosts }; Ports = $PortNames.Count
    }
}

function Test-GsRange([string]$Range) {
    # Lets the window show a range mistake before anything is sent.
    $max = if ($GS.Scan.Mode -eq 'Government') { $MaxGovernmentHosts } else { $MaxStandardHosts }
    @(Expand-IpList $Range $GS.Subnet $max | Where-Object { $_ -ne $GS.Scan.Connection.IP })
}

function Test-GsRangeText([string]$Range) {
    # Returns the problem in words, or empty text if the range is fine.
    try { if (@(Test-GsRange $Range).Count) { '' } else { 'That range has no other addresses to scan.' } }
    catch { $_.Exception.Message }
}

function Complete-GsScan([string]$Range, [string]$Confirm) {
    # Step 2: the active scan, only if confirmed and allowed. Then save.
    $scan = $GS.Scan
    $table = $GS.Table
    $government = $scan.Mode -eq 'Government'
    $ran = @($scan.WhatRan)
    if ($Range -and $Confirm -ceq 'SCAN') {
        $block = Get-CurrentBlock
        if ($block) { throw $block }
        $targets = Test-GsRange $Range
        Write-Step "Active scan confirmed for $Range ($(@($targets).Count) addresses)."
        $ran += 'pinged'
        try {
            $finished = if ($government) { Invoke-PingSweep $targets $table $GS.IfIndex $GS.Subnet 1 250 } else { Invoke-PingSweep $targets $table $GS.IfIndex $GS.Subnet 32 0 }
            Write-Step "Devices after ping: $($table.Count)."
            if ($finished -and -not $government) {
                $ran += 'checked ports'
                Invoke-DeviceChecks $table $targets
                $outside = $table.Count - @(Select-CheckTarget $table $targets).Count
                Write-Step 'Checked common ports, web titles and certificates inside the confirmed range.'
                if ($outside) { Write-Step "$outside address(es) outside that range were only overheard. They were not pinged or checked." }
            }
        }
        catch {
            if ($_.Exception.Message -ne 'Cancelled.') { throw }
            $GS.Sync.Cancel = $false
            $ran += 'stopped early'
            Write-Step 'Scan stopped by you. Saving what was found.' 'Yellow'
        }
        # Public IP: Standard only, and only as part of a confirmed scan.
        if (-not $government -and $finished -and $scan.Connection.Gateway) {
            try {
                $pub = Invoke-RestMethod -Uri 'https://ipinfo.io/json' -TimeoutSec 8 -NoProxy
                $scan.Connection.PublicIP = "$($pub.ip) $($pub.org)".Trim()
                Write-Step "Public IP (asked ipinfo.io): $($scan.Connection.PublicIP)"
            }
            catch { Write-Step 'Public IP lookup did not work.' }
        }
    }
    else { Write-Step 'Stayed listen-only.' }

    $gw = ($scan.Connection.Gateway -split '; ')[0]
    foreach ($d in $table.Values) { $d.Type = Get-DeviceType $d $gw }
    $scan.Devices = @($table.Values)
    $scan.WhatRan = $ran -join ', '
    $scan.Finished = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $shown = @(Get-SiteDevice @($scan) (Read-SiteDetails (Get-SiteFolder $scan.Mode $scan.Client $scan.Site)))
    Write-Step "Scan finished. $($shown.Count) devices from this plug point." 'Green'
    $scan.Log = @($GS.Log)
    $folder = Save-Scan $scan
    Set-GsProgress
    [pscustomobject]@{ Folder = $folder; Devices = $shown; Switches = $scan.Switches; Mode = $scan.Mode; Clients = @(Get-GsClient)
        Kind = 'Scan'; WhatRan = $scan.WhatRan; Client = $scan.Client; Site = $scan.Site }
}

function Import-GsList([string]$Path, [string]$Text, [string]$Mode, [string]$Client, [string]$Site, [string]$Label) {
    if (-not $Text.Trim() -and -not ($Path -and (Test-Path -LiteralPath $Path -PathType Leaf))) { throw 'Pick a file, or paste the list.' }
    if ($Mode -notin 'Standard', 'Government') { throw 'Pick Standard or Government.' }
    if (-not ($Client.Trim() -and $Site.Trim() -and $Label.Trim())) { throw 'Client, site and a name for the list are required.' }
    if ($Mode -eq 'Standard' -and @(Get-GsClient | Where-Object { $_.Client -eq $Client.Trim() -and $_.Section -eq 'Government' }).Count) {
        throw "$($Client.Trim()) is on the Government list. Pick Government."
    }
    $GS.Log.Clear()
    $scan = New-Scan $Mode ($Client.Trim()) ($Site.Trim()) "Import - $($Label.Trim())"
    $scan.Sensitive = 'Not asked (nothing was scanned)'
    $table = New-DeviceTable
    foreach ($r in (Read-AddressList $Path $Text)) { Add-Device $table $r.IP $r.MAC $r.Name 'Imported' '' }
    if ($table.Count -eq 0) { throw 'No lines with both an IP and a MAC address were found in that file.' }
    foreach ($d in $table.Values) { $d.Type = Get-DeviceType $d '' }
    Write-Step "Imported $($table.Count) devices from $(if ($Text.Trim()) { 'pasted text' } else { [IO.Path]::GetFileName($Path) })." 'Green'
    if ($Mode -eq 'Government' -and -not $Text.Trim()) { Write-Step 'The original file is not encrypted. Delete it when you no longer need it.' 'Yellow' }
    $scan.Devices = @($table.Values)
    $scan.WhatRan = 'Imported a list'
    $scan.Finished = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $scan.Log = @($GS.Log)
    $folder = Save-Scan $scan
    [pscustomobject]@{ Folder = $folder; Devices = @(Get-SiteDevice @($scan) (Read-SiteDetails $folder)); Switches = @(); Mode = $Mode; Clients = @(Get-GsClient)
        Kind = 'Import'; WhatRan = $scan.WhatRan; Client = $scan.Client; Site = $scan.Site }
}

function Get-GsSite {
    # Every site on the client list plus anything already scanned, with the date of the last scan.
    $done = @{}
    $rows = @(foreach ($r in (Get-GsClient)) { if ($r.Site) { [pscustomobject]@{ Section = $r.Section; Client = $r.Client; Site = $r.Site; Folder = (Get-SiteFolder $r.Section $r.Client $r.Site) } } })
    foreach ($r in $rows) { $done[$r.Folder] = $true }
    foreach ($d in (Get-ChildItem -Path (Join-Path $GS.Root 'Reports' '*' '*' '*') -Directory -ErrorAction SilentlyContinue)) {
        if (-not $done[$d.FullName]) { $rows += [pscustomobject]@{ Section = $d.Parent.Parent.Name; Client = $d.Parent.Name; Site = $d.Name; Folder = $d.FullName } }
    }
    foreach ($r in ($rows | Sort-Object Section, Client, Site)) {
        $last = Get-ChildItem -LiteralPath $r.Folder -File -Filter 'scan-*' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        $r | Add-Member -NotePropertyName Last -NotePropertyValue $(if ($last) { $last.LastWriteTime.ToString('yyyy-MM-dd') } else { '' }) -PassThru
    }
}

function Get-ClientPath { Join-Path $GS.Root 'clients.csv' }

function Get-GsClient {
    $path = Get-ClientPath
    if (Test-Path -LiteralPath $path) { Import-Csv -LiteralPath $path | Where-Object { $_.Client -and $_.Section -in 'Standard', 'Government' } }
}

function Save-ClientList($Rows) {
    # Written beside the old list, then swapped in, so a crash cannot leave half a list.
    $path = Get-ClientPath
    if (@($Rows).Count) { $Rows | Sort-Object Section, Client, Site | Select-Object Client, Site, Section, Sensitive | Export-Csv -LiteralPath "$path.new" -Encoding utf8 }
    else { Set-Content -LiteralPath "$path.new" -Value 'Client,Site,Section,Sensitive' -Encoding utf8 }
    Move-Item -LiteralPath "$path.new" -Destination $path -Force
}

function Add-GsClient([string]$Client, [string]$Site, [string]$Section, [string]$Sensitive) {
    $Client = $Client.Trim(); $Site = $Site.Trim()
    if (-not $Client) { throw 'Type a client name.' }
    if ($Section -notin 'Standard', 'Government') { throw 'Pick Standard or Government.' }
    $rows = @(Get-GsClient)
    $same = @($rows | Where-Object { $_.Client -eq $Client })
    # One client belongs to one section. Government always wins, so a client cannot drift to the looser rules.
    if (@($same | Where-Object { $_.Section -eq 'Government' }).Count) { $Section = 'Government' }
    if (@($same | Where-Object { $_.Sensitive -eq 'Yes' }).Count) { $Sensitive = 'Yes' }
    foreach ($r in $same) { $r.Section = $Section; $r.Sensitive = $Sensitive }
    if (-not @($same | Where-Object { $_.Site -eq $Site }).Count) {
        $rows += [pscustomobject]@{ Client = $Client; Site = $Site; Section = $Section; Sensitive = $Sensitive }
    }
    # A blank-site line is only a placeholder. Drop it once the client has a real site.
    if ($Site) { $rows = @($rows | Where-Object { -not ($_.Client -eq $Client -and -not $_.Site) }) }
    Save-ClientList $rows
    Get-GsClient
}

function Remove-GsClient([string]$Client, [string]$Site) {
    # Removes list entries only. Saved scans stay where they are.
    $rows = @(Get-GsClient)
    $keep = @($rows | Where-Object { -not ($_.Client -eq $Client.Trim() -and (-not $Site.Trim() -or $_.Site -eq $Site.Trim())) })
    if ($keep.Count -eq $rows.Count) { throw 'That client or site is not on the list.' }
    Save-ClientList $keep
    Write-Step "Removed $($Client.Trim()) $($Site.Trim()) from the list. Saved scans were not touched."
    Get-GsClient
}

function Get-NameFromEntry($Entry, [string]$Fallback) {
    if ($Entry -is [string]) { return $Entry }
    foreach ($want in 'DisplayName', 'ClientName', 'CustomerName', 'CompanyName', 'Client', 'Customer', 'Company', 'Name') {
        $p = $Entry.PSObject.Properties[$want]
        if ($p -and $p.Value -is [string] -and $p.Value.Trim()) { return $p.Value }
    }
    $Fallback
}

function Import-GsClientList([string]$Path) {
    # Reads client NAMES only from a JSON or CSV file. Tenant IDs, accounts and anything else are ignored.
    $names = @()
    if ([IO.Path]::GetExtension($Path) -eq '.json') {
        $data = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json -NoEnumerate
        if ($data -isnot [array]) {
            $lists = @($data.PSObject.Properties | Where-Object { $_.Value -is [array] })
            if ($lists.Count -eq 1) { $data = $lists[0].Value }
        }
        $names = if ($data -is [array]) { foreach ($e in $data) { Get-NameFromEntry $e '' } }
        else { foreach ($p in $data.PSObject.Properties) { if ($p.Value -is [string]) { $p.Name } else { Get-NameFromEntry $p.Value $p.Name } } }
    }
    else { $names = foreach ($e in (Import-Csv -LiteralPath $Path)) { Get-NameFromEntry $e '' } }
    $names = @($names | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() } | Sort-Object -Unique)
    if ($names.Count -eq 0) { throw 'No client names were found in that file.' }

    $rows = @(Get-GsClient)
    $added = 0
    foreach ($n in $names) {
        if (@($rows | Where-Object { $_.Client -eq $n }).Count) { continue }
        $public = $n -match '^(Town|City|County|State) of|Library|School'
        $rows += [pscustomobject]@{ Client = $n; Site = ''; Section = if ($public) { 'Government' } else { 'Standard' }; Sensitive = '' }
        $added++
    }
    Save-ClientList $rows
    Write-Step "Added $added of $($names.Count) client names. Check that each one is in the right section." 'Green'
    Get-GsClient
}

function Find-GsVendor([string]$Mac) {
    $m = Format-Mac $Mac
    if (-not $m) { return 'That is not a full MAC address.' }
    if (-not $GS.Oui) { return 'Download the vendor list first.' }
    $v = Get-Vendor $m
    if (-not $v) { return "$m  not on the list" }
    "$m  $v$(if ($v -match $RestrictedPattern) { '  (on your never-scan list)' })"
}

function Export-GsCertificate([string]$Path, [securestring]$Password) {
    # Backs up the certificate that opens encrypted Government reports.
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=GhostScout Reports' -and $_.HasPrivateKey } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (-not $cert) { throw 'There is nothing to back up yet. The certificate is created by the first Government scan.' }
    $cert | Export-PfxCertificate -FilePath $Path -Password $Password -CryptoAlgorithmOption AES256_SHA256 | Out-Null
    Write-Step "Certificate backed up to $Path. Keep the file and its password in separate safe places." 'Green'
    $true
}

#endregion

#region ---------- Import and self-test ----------

function Read-AddressList([string]$Path, [string]$Text) {
    # Finds an IP and a MAC on each line, so it works with most ARP tables and DHCP exports.
    $ipRx = '(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?![\d.])'
    $macRx = '(?<![0-9A-Fa-f])(?:(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})(?![0-9A-Fa-f])'
    if (-not $Text.Trim() -and [IO.Path]::GetExtension($Path) -eq '.csv') {
        foreach ($row in (Import-Csv -LiteralPath $Path)) {
            $props = @($row.PSObject.Properties)
            $ipCell = @($props | Where-Object { $_.Name -match '^\s*ip' -and $_.Value -match $ipRx })[0]
            $all = ($props | ForEach-Object { $_.Value }) -join ' | '
            $ipText = if ($ipCell) { $ipCell.Value } else { $all }
            $nameCell = @($props | Where-Object { $_.Name -match '^\s*(host|client|device)?\s*name\s*$' })[0]
            if ($ipText -match $ipRx) {
                $ip = $Matches[0]
                if ($all -match $macRx) { [pscustomobject]@{ IP = $ip; MAC = (Format-Mac $Matches[0]); Name = "$($nameCell.Value)" } }
            }
        }
        return
    }
    $lines = if ($Text.Trim()) { $Text -split '\r?\n' } else { Get-Content -LiteralPath $Path }
    foreach ($line in $lines) {
        if ($line -match $ipRx) {
            $ip = $Matches[0]
            if ($line -match $macRx) { [pscustomobject]@{ IP = $ip; MAC = (Format-Mac $Matches[0]); Name = '' } }
        }
    }
}

function Test-GsEngine {
    # Checks the parsing with made-up packets and builds a sample report. Touches no network.
    $results = [Collections.Generic.List[object]]::new()
    function Check([string]$What, $Got, $Want) {
        $ok = "$Got" -ceq "$Want"
        $results.Add([pscustomobject]@{ Pass = $ok; Name = $What; Detail = if ($ok) { '' } else { "got '$Got', wanted '$Want'" } })
    }
    function Hex([string]$Text) { [Convert]::ToBase64String([Convert]::FromHexString(($Text -replace '\s', ''))) }

    $lldp = Hex ('0180C200000E 001122334455 88CC' +
        '0207 04 001122334455' + '0406 05 476930 2F35' + '0602 0078' +
        '0A08 44454D4F2D535731' + '100C 05 01 C0000202 02 00000001 00' + 'FE06 0080C2 01 0014' + '0000')
    $cdp = Hex ('01000CCCCCCC 0011223344AA 0028 AAAA03 00000C 2000 02B4 0000' +
        '0001 000C 44454D4F2D535732' + '0003 0009 4769302F37' + '000A 0006 001E')
    $arp = Hex 'FFFFFFFFFFFF 001122334466 0806 0001 0800 06 04 0001 001122334466 C000020A 000000000000 C0000201'
    $dhcpBody = '01010600' + ('00' * 24) + '001122334477' + ('00' * 10) + ('00' * 192) + '63825363' +
        '3501 03' + '3204 C0000214' + '0C07 44454D4F2D5043' + '3C08 4D53465420352E30' + 'FF'
    $dhcp = Hex ('FFFFFFFFFFFF 001122334477 0800 45000000 00000000 4011 0000 00000000 FFFFFFFF 0044 0043 0000 0000' + $dhcpBody)

    $t = New-DeviceTable
    $r = Read-Frames @($lldp, $cdp, $arp, $dhcp, 'AAAA') $t '00-00-00-00-00-01'
    $l = $r.Switches | Where-Object Protocol -eq 'LLDP'
    $c = $r.Switches | Where-Object Protocol -eq 'CDP'
    Check 'LLDP switch name' $l.Name 'DEMO-SW1'
    Check 'LLDP port' $l.Port 'Gi0/5'
    Check 'LLDP VLAN' $l.VLAN '20'
    Check 'LLDP address' $l.Address '192.0.2.2'
    Check 'CDP switch name' $c.Name 'DEMO-SW2'
    Check 'CDP port' $c.Port 'Gi0/7'
    Check 'CDP VLAN' $c.VLAN '30'
    Check 'ARP device' $t['192.0.2.10'].MAC '00-11-22-33-44-66'
    Check 'DHCP device name' $t['192.0.2.20'].Name 'DEMO-PC'
    $n = Get-SubnetInfo '192.0.2.77' 26
    Check 'Subnet math' "$($n.Text) $($n.Count)" '192.0.2.64/26 62'
    Check 'Range parsing' (@(Expand-IpList '192.0.2.70, 192.0.2.80-82' $n 64) -join ' ') '192.0.2.70 192.0.2.80 192.0.2.81 192.0.2.82'
    $blocked = try { Expand-IpList '192.0.2.10' $n 64 | Out-Null; 'allowed' } catch { 'blocked' }
    Check 'Address outside the subnet' $blocked 'blocked'
    Check 'Cisco MAC format' (Format-Mac '0011.2233.44ff') '00-11-22-33-44-FF'
    # The never-scan list is empty by default, so the test uses its own.
    $RestrictedPattern = 'Demo Restricted'
    $RestrictedPorts = @{ 65001 = 'Demo protocol' }
    $box1 = New-DeviceTable
    Add-Device $box1 '192.0.2.99' '00-11-22-33-44-99' '' 'Demo' ''
    $box1['192.0.2.99'].Vendor = 'Demo Restricted Inc'
    Check 'Restricted maker is recognized' (Get-RestrictedDevice $box1).Count 1
    Check 'HTML is made safe' (E '<script>') '&lt;script&gt;'

    $rows = @(New-HtmlTable 'IP', 'Name' @($t.Values) 'IP')
    Check 'Report table builds' ($rows[0] -match '192\.0\.2\.20' -and $rows[0] -match 'DEMO-PC') 'True'

    # Every safety rule, checked against the same function a real scan uses.
    $safe = @{ Sensitive = 'No'; HasSubnet = $true; HasVendors = $true; Restricted = 0 }
    Check 'Safe network may be scanned' (Get-ScanBlock @safe) ''
    foreach ($case in @(@('Sensitive', 'Yes'), @('Sensitive', 'Not sure'), @('Sensitive', ''), @('HasSubnet', $false), @('HasVendors', $false), @('Restricted', 1))) {
        $try = $safe.Clone()
        $try[$case[0]] = $case[1]
        Check "Scan blocked when $($case[0]) is '$($case[1])'" ([bool](Get-ScanBlock @try)) 'True'
    }

    # A restricted port, recognized from traffic instead of the maker.
    $barred = Hex ('FFFFFFFFFFFF 0011223344B1 0800 45000000 00000000 4011 0000 C0000232 FFFFFFFF FDE9 FDE9 0000 0000')
    $kit = New-DeviceTable
    [void](Read-Frames @($barred) $kit '00-00-00-00-00-01')
    Check 'Restricted port is recognized' $kit['192.0.2.50'].Restricted 'Demo protocol'
    Check 'It locks active scanning' (@(Get-RestrictedDevice $kit).Count) 1
    Check 'Normal traffic does not' (@(Get-RestrictedDevice $t).Count) 0

    # Client list rules, on a temporary copy.
    $realRoot = $GS.Root
    $GS.Root = Join-Path $realRoot "selftest-$([guid]::NewGuid())"
    New-Item -ItemType Directory -Path $GS.Root | Out-Null
    try {
        [void](Add-GsClient 'Demo Agency' '' 'Government' 'Yes')
        [void](Add-GsClient 'Demo Agency' 'Annex' 'Standard' '')
        $row = @(Get-GsClient)
        Check 'Government client stays Government' "$($row.Count) $($row[0].Section) $($row[0].Sensitive) $($row[0].Site)" '1 Government Yes Annex'
        $file = Join-Path $GS.Root 'list.json'
        '[{"Code":"A","DisplayName":"Alpha LLC","TenantId":"x"},{"Code":"T","DisplayName":"City of Demo"}]' | Set-Content -LiteralPath $file
        [void](Import-GsClientList $file)
        $all = @(Get-GsClient)
        Check 'Client import' (($all | ForEach-Object { "$($_.Client)=$($_.Section)" }) -join ',') 'City of Demo=Government,Demo Agency=Government,Alpha LLC=Standard'
        '{"Beta":{"TenantId":"x"},"Gamma":{"Name":"Gamma Inc"}}' | Set-Content -LiteralPath $file
        Check 'Client import, second layout' (@(Import-GsClientList $file).Count) 5
        $why = try { Start-GsScan -Mode Standard -Client 'Demo Agency' -Site S -PlugPoint P -Sensitive No; 'allowed' } catch { $_.Exception.Message }
        Check 'Government client refused in Standard' ($why -like '*Government list*') 'True'
        $why = try { Start-GsScan -Mode Government -Client 'Demo Agency' -Site S -PlugPoint P -Sensitive No -Approver A -Ticket 1; 'allowed' } catch { $_.Exception.Message }
        Check 'A "No" must be confirmed for a flagged client' ($why -like '*has to be confirmed*') 'True'

        # Refiling a scan that was saved under the wrong client.
        $wrong = New-Scan 'Standard' 'Alpha LLC' 'Main Office' 'Port 1'
        $box = New-DeviceTable
        Add-Device $box '10.9.20.9' '00-11-22-33-55-09' 'PC' 'Demo' ''
        $wrong.Devices = @($box.Values)
        $was = Save-Scan $wrong
        $rowsIn = @([pscustomobject]@{ Key = '00-11-22-33-55-09'; Name = 'Front PC'; Type = ''; Location = 'Desk'; Notes = '' })
        [void](Save-GsDetails $was $rowsIn @([pscustomobject]@{ Network = '10.9.20.0/24'; VLAN = '20'; Name = 'Office' }))
        [void](Move-GsSite $was 'Beta LLC' 'Branch')
        $now = Get-GsDetails (Get-SiteFolder 'Standard' 'Beta LLC' 'Branch')
        Check 'Move keeps the scan and its names' "$($now.Title), $($now.Devices[0].Name), $($now.Devices[0].NetworkLabel), $(Test-Path -LiteralPath $was)" 'Beta LLC - Branch, Front PC, VLAN 20 - Office, False'
        Check 'Old client stays on the list' (@(Get-GsClient | Where-Object { $_.Client -eq 'Alpha LLC' -and -not $_.Site }).Count) 1
    }
    finally {
        Remove-Item -LiteralPath $GS.Root -Recurse -Force -ErrorAction SilentlyContinue
        $GS.Root = $realRoot
    }
    # What devices say about themselves.
    $talk = New-DeviceTable
    [void](Read-Frames @((Hex 'FFFFFFFFFFFF0011223344C10800450000AC0000000040110000C000023DFFFFFFFF14E914E9009800000000840000000003000000000464656D6F0B5F676F6F676C6563617374045F746370056C6F63616C000010000100000078001F0A666E3D44656D6F205456136D643D4368726F6D656361737420556C7472610964656D6F2D63617374C02200010001000000780004C000023D0B5F676F6F676C6563617374045F746370056C6F63616C00000C0001000000780002C00C'),
        (Hex 'FFFFFFFFFFFF0011223344C90800450000AC0000000040110000C0000201FFFFFFFF14E914E9009800000000840000000003000000000464656D6F0B5F676F6F676C6563617374045F746370056C6F63616C000010000100000078001F0A666E3D44656D6F205456136D643D4368726F6D656361737420556C7472610964656D6F2D63617374C02200010001000000780004C000023E0B5F676F6F676C6563617374045F746370056C6F63616C00000C0001000000780002C00C'),
        (Hex 'FFFFFFFFFFFF0011223344C308004500003C0000000040110000C000023FFFFFFFFF9C402711002800000100001C0B000744656D6F2D415014000655362D50726F030006362E372E3331'),
        (Hex 'FFFFFFFFFFFF0011223344C408004500004C0000000040110000C0000240FFFFFFFF008A008A0038000011020001C0000240008A006400002045454546454E4550434E4641454444484341434143414341434143414341414100')) $talk '00-00-00-00-00-01')
    Check 'mDNS name and model' "$($talk['192.0.2.61'].Name), $($talk['192.0.2.61'].Model), $($talk['192.0.2.61'].Announces)" 'Demo TV, Chromecast Ultra, Google Cast'
    Check 'Repeated mDNS is credited to the right device' "$($talk['192.0.2.62'].Name)|$($talk['192.0.2.1'].Name)" 'Demo TV|'
    Check 'Ubiquiti name and model' "$($talk['192.0.2.63'].Name), $($talk['192.0.2.63'].Model), $($talk['192.0.2.63'].Software)" 'Demo-AP, U6-Pro, 6.7.31'
    Check 'NetBIOS computer name' $talk['192.0.2.64'].Name 'DEMO-PC7'
    Check 'Only the confirmed range is checked' ((Select-CheckTarget $talk @('192.0.2.61', '192.0.2.200')).IP -join ',') '192.0.2.61'

    # Traffic heard on a mirror port. Two routed addresses share the router's MAC, so neither keeps it.
    $wire = New-DeviceTable
    $lines = 'S|00-11-22-33-66-01|10.9.40.5|65001|TCP|', 'C|00-11-22-33-66-02|10.9.40.6|65001|TCP|', 'S|00-11-22-33-66-03|10.9.40.7|443|TCP|',
        'S|00-11-22-33-66-09|10.9.50.1|80|TCP|', 'S|00-11-22-33-66-09|10.9.51.1|80|TCP|', 'S|00-11-22-33-66-09|8.8.8.8|443|TCP|'
    Read-Senders $lines $wire '00-00-00-00-00-01' $null
    Check 'Restricted device heard in traffic' "$($wire['10.9.40.5'].Restricted), $(Get-DeviceType $wire['10.9.40.5'] '')" 'Demo protocol, Restricted equipment'
    Check 'Computer using it heard in traffic' (Get-DeviceType $wire['10.9.40.6'] '') 'Computer using restricted equipment'
    Check 'Normal service heard in traffic' $wire['10.9.40.7'].Announces 'HTTPS in use'
    Check 'Routed traffic does not borrow the router MAC' "$($wire['10.9.50.1'].MAC)|$($wire.Contains('8.8.8.8'))" '|False'
    Check 'Restricted equipment heard locks scanning' (@(Get-RestrictedDevice $wire).Count) 2

    # One uniform list: a router on two VLANs is one device, and devices are filed by network.
    $mk = { param($Ip, $Mac, $Name, $Ports) $x = New-DeviceTable; Add-Device $x $Ip $Mac $Name 'Heard: ARP' ''; $x.Values | ForEach-Object { $_.OpenPorts = $Ports; $_ } }
    $demo = New-Scan 'Standard' 'Demo' 'Site' 'Closet, Demo switch, Port 1'
    $demo.WhatRan = 'Listened, pinged'
    $demo.Connection.Subnet = '10.9.20.0/24'; $demo.Connection.Gateway = '10.9.20.1'
    $demo.Switches = @([pscustomobject]@{ Protocol = 'LLDP'; Name = 'DEMO-SW'; Port = 'Port 3'; PortDescription = ''; VLAN = ''; Address = '10.9.10.5'; Model = 'Demo-24, 1.0'; ChassisMac = '00-11-22-33-55-05'; Capabilities = 'Switch' })
    $wire['10.9.40.5'].Name = 'DEMO-CTRL'
    $demo.Devices = @($wire['10.9.40.5'], $wire['10.9.40.6']) + @((& $mk '10.9.20.1' '00-11-22-33-55-01' 'demo-fw' '443 HTTPS'), (& $mk '10.9.30.1' '00-11-22-33-55-01' 'demo-fw' ''), (& $mk '10.9.20.9' '00-11-22-33-55-09' 'DESKTOP-DEMO' '3389 RDP'), (& $mk '10.9.30.7' '00-11-22-33-55-07' '' ''))
    $notes = New-EmptyDetails
    $notes.Networks['10.9.30.0/24'] = @{ Vlan = '30'; Name = 'Demo IoT' }
    $notes.Devices['00-11-22-33-55-07'] = @{ Name = 'Thermostat'; Type = 'Smart home device'; Location = 'Hallway' }
    $flat = @(Get-SiteDevice @($demo) $notes)
    Check 'Router on two VLANs is one device' "$($flat.Count) $(@($flat | Where-Object IP -eq '10.9.20.1')[0].OtherIPs)" '6 10.9.30.1'
    Check 'Types are worked out' (($flat | ForEach-Object { $_.Type }) -join ', ') 'Switch, Firewall or gateway, Windows computer, Smart home device, Restricted equipment, Computer using restricted equipment'
    Check 'Names added by hand are used' "$($flat[3].Name), $($flat[3].Location), $($flat[3].NetworkLabel)" 'Thermostat, Hallway, VLAN 30 - Demo IoT'
    $nets = @(Get-SiteNetwork @($demo) $flat $notes)
    Check 'Networks are listed in order' (($nets | ForEach-Object { $_.Network }) -join ' ') '10.9.10.0/24 10.9.20.0/24 10.9.30.0/24 10.9.40.0/24'
    Check 'Gateway of another VLAN' $nets[2].Gateway '10.9.30.1 (demo-fw)'
    $found = @(Get-SiteFinding @($demo) $flat) -join "`n"
    Check 'Findings: port, VLANs, RDP' (($found -match 'switch says Port 3') -and ($found -match '10\.9\.30\.0/24 reached Port 3 on DEMO-SW') -and ($found -match 'Remote Desktop')) 'True'
    $page = New-SiteHtml @($demo) $flat '' 'GSR-SELFTEST' $notes
    # The sample page is meant to be shared, so it carries no real names or IDs.
    $real = $GS.Owner, $GS.Copy
    $GS.Owner = 'Your Name'; $GS.Copy = 'GSC-0000000000'
    try { $GS.DemoPage = (New-SiteHtml @($demo) $flat '' 'GSR-SAMPLE' $notes) -replace 'CIMSYS Inc', 'Demo Maker' }
    finally { $GS.Owner, $GS.Copy = $real }
    Check 'Restricted equipment has its own section' ($page -match '<h2>Restricted equipment</h2>' -and $page -match 'DEMO-CTRL') 'True'
    $say = Read-SsdpText "NOTIFY * HTTP/1.1`r`nSERVER: Demo/1.0 UPnP/1.0`r`nNT: roku:ecp`r`n"
    $ask = Read-SsdpText "M-SEARCH * HTTP/1.1`r`nST: roku:ecp`r`nUSER-AGENT: Demo Phone/2`r`n"
    Check 'SSDP says what a device is' "$($say.Announces), $($say.Software)|$($ask.Announces), $($ask.Software)" 'Roku, Demo/1.0 UPnP/1.0|, Demo Phone/2'
    $keep = $GsSettings.MyNetwork; $GsSettings.MyNetwork = 'Self Test Lab'
    $mine = New-Scan 'Standard' 'Self Test Lab' 'Bench' 'Port 3'
    $mine.Connection.IP = '10.9.20.50'; $mine.Connection.MAC = '00-11-22-33-77-50'; $mine.Connection.Subnet = '10.9.20.0/24'
    $other = New-Scan 'Standard' 'Demo' 'Site' 'Port 3'
    $other.Connection = $mine.Connection
    $counts = "$(@(Get-SiteDevice @($mine) $notes).Count) $(@(Get-SiteDevice @($other) $notes).Count)"
    $GsSettings.MyNetwork = $keep
    Check 'Your own PC is listed for your own network only' $counts '1 0'
    $serial = & $mk '10.9.30.8' '00-11-22-33-55-08' 'YN00NY000001' ''
    $proper = & $mk '10.9.30.8' '00-11-22-33-55-08' '65TCLRokuTV' ''
    $older = New-Scan 'Standard' 'Demo' 'Site' 'Port 3'; $older.Started = '2026-01-01 10:00:00'; $older.Devices = @($proper)
    $newer = New-Scan 'Standard' 'Demo' 'Site' 'Port 3'; $newer.Started = '2026-01-02 10:00:00'; $newer.Devices = @($serial)
    $both = @(Get-SiteDevice @($older, $newer) $notes)[0]
    Check 'A real name beats a newer serial number' "$($both.Name), $($both.Type), $(@(Get-SiteDevice @($newer) $notes)[0].Name)" '65TCLRokuTV, TV, YN00NY000001'
    Check 'Placeholder names are ignored' "$(Test-JunkName 'none-2') $(Test-JunkName '67B090BCDBAE') $(Test-JunkName 'DEMO-PC')" 'True True False'
    Check 'Chromecast named after a TV' (Get-DeviceType ([pscustomobject]@{ Name = 'Living Room TV'; Model = 'Chromecast'; Vendor = 'Google, Inc.' }) '') 'Streaming or voice device'
    Check 'Restricted note says listening only' ($page -match 'Nothing was sent to these devices') 'True'
    $pinged = New-Scan 'Standard' 'Demo' 'Site' 'Port 9'
    $pinged.WhatRan = 'Listened, pinged'; $pinged.Connection.Subnet = '10.9.40.0/24'; $pinged.Devices = @($wire['10.9.40.5'])
    $second = New-SiteHtml @($pinged) @(Get-SiteDevice @($pinged) $notes) '' 'GSR-SELFTEST' $notes
    Check 'Restricted note admits a ping' ($second -match 'was pinged' -and $second -notmatch 'Nothing was sent to these devices') 'True'
    Check 'Report is grouped by VLAN' ($page -match 'VLAN 30 - Demo IoT' -and $page -match 'Thermostat') 'True'
    Check 'Report carries the signature' ($page -match "GhostScout by $([regex]::Escape((E $GS.Owner)))" -and ([regex]::Matches($page, 'GSR-SELFTEST').Count -ge 5) -and $page -match 'app \(c\) 2026 Jeff Jean Gilles') 'True'
    Check 'Pasted list' (@(Read-AddressList '' "192.0.2.41 0011.2233.4441`r`n192.0.2.42 00:11:22:33:44:42").Count) 2

    # Import: Windows, Cisco and SonicWall-style lines.
    $tmp = Join-Path $GS.Root "selftest-$([guid]::NewGuid()).txt"
    try {
        Set-Content -LiteralPath $tmp -Value '  192.0.2.31   00-11-22-33-44-31  dynamic', 'Internet 192.0.2.32 5 0011.2233.4432 ARPA Vlan1', '192.0.2.33 X0 00:11:22:33:44:33', 'no address here'
        $got = @(Read-AddressList $tmp)
        Check 'Import reads three formats' "$($got.Count) $($got[1].MAC)" '3 00-11-22-33-44-32'
    }
    finally { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue }

    # Encryption round trip with the real report certificate, if one exists already.
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq 'CN=GhostScout Reports' -and $_.HasPrivateKey } | Select-Object -First 1
    if ($cert) {
        $locked = Protect-CmsMessage -Content 'ghost' -To $cert.Thumbprint
        Check 'Encryption round trip' (Unprotect-CmsMessage -Content $locked) 'ghost'
    }
    $results
}

#endregion
