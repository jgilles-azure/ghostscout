<#
    GhostScout listener. This is the ONLY part that runs as administrator, because Windows
    does not let a normal account read network traffic. It sends nothing.

    Part 1  Announcements: LLDP and CDP (switches), broadcasts (ARP, DHCP, NetBIOS),
            mDNS and SSDP. Devices use these to say who they are.
    Part 2  Everything else that reaches this port. Only the first 64 bytes of each frame are
            read. It keeps the sender's address and the port number, never the content, and
            never who was talking to whom. On a mirror port this shows every device in use.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

param(
    [Parameter(Mandatory)][int]$IfIndex,
    [Parameter(Mandatory)][ValidateRange(5, 3600)][int]$Seconds,
    [Parameter(Mandatory)][string]$OutFile
)
$ErrorActionPreference = 'Stop'

# As administrator, only ever write to a GhostScout capture file.
if ($OutFile -notmatch '^[A-Za-z]:\\[^"<>|?*]+\\GhostScout\\capture-[0-9a-f\-]{36}\.json$' -or $OutFile -match '\.\.') { exit 2 }

$macs = '01-80-C2-00-00-0E', '01-80-C2-00-00-03', '01-80-C2-00-00-00',   # LLDP
        '01-00-0C-CC-CC-CC',                                             # CDP
        'FF-FF-FF-FF-FF-FF',                                             # broadcast
        '01-00-5E-00-00-FB',                                             # mDNS
        '01-00-5E-7F-FF-FA'                                              # SSDP
$name = 'GhostScout'
$etl = Join-Path ([IO.Path]::GetTempPath()) "ghostscout-$([guid]::NewGuid()).etl"
$result = [ordered]@{ Ok = $false; Error = ''; Frames = @(); Senders = @(); Foreign = 0; Note = '' }

function Remove-Session {
    Stop-NetEventSession -Name $name -ErrorAction SilentlyContinue
    Remove-NetEventSession -Name $name -ErrorAction SilentlyContinue
}

function Invoke-Capture([string]$AdapterName, [int]$For, [hashtable]$Filter, [int]$SizeMb) {
    Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue
    New-NetEventSession -Name $name -CaptureMode SaveToFile -LocalFilePath $etl -MaxFileSize $SizeMb | Out-Null
    try {
        Add-NetEventPacketCaptureProvider -SessionName $name -Level 4 -CaptureType Physical @Filter | Out-Null
        Add-NetEventNetworkAdapter -Name $AdapterName -PromiscuousMode $true | Out-Null
        Start-NetEventSession -Name $name
        $until = (Get-Date).AddSeconds($For)
        # The app makes this file when you press Stop.
        while ((Get-Date) -lt $until -and -not (Test-Path -LiteralPath "$OutFile.stop")) { Start-Sleep -Seconds 1 }
        Stop-NetEventSession -Name $name
    }
    finally { Remove-Session }
}

function Get-CapturedFrame([int]$Max) {
    Get-WinEvent -Path $etl -Oldest -FilterXPath '*[System[EventID=1001]]' -ErrorAction SilentlyContinue |
        Select-Object -First $Max | ForEach-Object {
            foreach ($p in $_.Properties) { if ($p.Value -is [byte[]] -and $p.Value.Length -ge 14) { , $p.Value; break } }
        }
}

try {
    $adapter = Get-NetAdapter -InterfaceIndex $IfIndex
    $own = ($adapter.MacAddress -replace '[^0-9A-Fa-f]', '').ToUpper()
    foreach ($s in @(Get-NetEventSession -ErrorAction SilentlyContinue)) {
        if (-not $s) { continue }
        if ($s.Name -ne $name) { throw "Another capture session named '$($s.Name)' already exists. Stop it first." }
        Remove-Session
    }

    # Part 1: announcements. At least 65 seconds, because Cisco switches speak once a minute.
    $first = [int][math]::Max(65, $Seconds * 0.6)
    Invoke-Capture $adapter.Name $first @{ LinkLayerAddress = $macs; TruncationLength = 1514 } 50
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    Get-CapturedFrame 50000 | ForEach-Object { [void]$seen.Add([Convert]::ToBase64String($_)) }
    $result.Frames = @($seen)
    $result.Ok = $true

    # Part 2: who else is active. If this part fails, part 1 still counts.
    try {
        Invoke-Capture $adapter.Name ([int][math]::Max(15, $Seconds - $first)) @{ TruncationLength = 64 } 64
        $senders = New-Object 'System.Collections.Generic.HashSet[string]'
        Get-CapturedFrame 200000 | ForEach-Object {
            $f = $_
            $from = [BitConverter]::ToString($f, 6, 6)
            $to = [BitConverter]::ToString($f, 0, 6)
            if (($from -replace '-', '') -eq $own -or ($to -replace '-', '') -eq $own) { return }
            $single = ($f[0] -band 1) -eq 0
            if ($single) { $result.Foreign++ }
            $type = $f[12] * 256 + $f[13]; $p = 14; $vlan = ''
            if ($type -eq 0x8100 -and $f.Length -ge 18) { $vlan = ($f[14] * 256 + $f[15]) -band 4095; $type = $f[16] * 256 + $f[17]; $p = 18 }
            if ($type -ne 0x0800 -or $f.Length -lt $p + 20) { return }
            $ip = '{0}.{1}.{2}.{3}' -f $f[$p + 12], $f[$p + 13], $f[$p + 14], $f[$p + 15]
            $kind = $f[$p + 9]
            $q = $p + ($f[$p] -band 15) * 4
            if ($kind -notin 6, 17 -or $f.Length -lt $q + 4) { [void]$senders.Add("A|$from|$ip|||$vlan"); return }
            $source = $f[$q] * 256 + $f[$q + 1]
            $target = $f[$q + 2] * 256 + $f[$q + 3]
            # The lower port number is the service. S = this sender offers it, C = this sender uses it, M = sent to a group.
            if ($single -and $source -le $target) { $role = 'S'; $port = $source } elseif ($single) { $role = 'C'; $port = $target } else { $role = 'M'; $port = $target }
            [void]$senders.Add("$role|$from|$ip|$port|$(if ($kind -eq 6) { 'TCP' } else { 'UDP' })|$vlan")
        }
        $result.Senders = @($senders)
    }
    catch { $result.Note = $_.Exception.Message }
}
catch { $result.Error = $_.Exception.Message }
finally {
    Remove-Item -LiteralPath $etl -Force -ErrorAction SilentlyContinue
}
# Write under a temporary name, then rename, so the app never reads half a file.
$result | ConvertTo-Json -Depth 4 -Compress | Set-Content -LiteralPath "$OutFile.part" -Encoding UTF8
Move-Item -LiteralPath "$OutFile.part" -Destination $OutFile -Force
