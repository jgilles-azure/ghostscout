#Requires -Version 7.2
<#
    GhostScout: the window. All scanning and safety rules are in GhostScout.Engine.ps1.
    Runs as your normal account. Only GhostScout.Listen.ps1 asks for administrator approval.

    -SelfTest <file>   run the engine checks, write the results to <file>, and exit
    -Snapshot <folder> save a picture of every page (made-up data) and exit
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

param([string]$SelfTest, [string]$Snapshot)
$ErrorActionPreference = 'Stop'
$enginePath = Join-Path $PSScriptRoot 'GhostScout.Engine.ps1'
$dataRoot = Join-Path $env:LOCALAPPDATA 'GhostScout'

if ($SelfTest) {
    . $enginePath
    $code = 1
    try {
        [void](Initialize-GhostScout $dataRoot $null)
        $results = @(Test-GsEngine)
        $bad = @($results | Where-Object { -not $_.Pass }).Count
        $lines = $results | ForEach-Object { "$(if ($_.Pass) { 'PASS' } else { 'FAIL' })  $($_.Name)  $($_.Detail)" }
        $lines += "$($results.Count) checks, $bad failed"
        if ($results.Count -gt 0 -and $bad -eq 0) { $code = 0 }
    }
    catch { $lines = "FAIL  Engine stopped: $($_.Exception.Message) at $($_.InvocationInfo.PositionMessage)" }
    $lines | Set-Content -LiteralPath $SelfTest -Encoding utf8
    # A sample report with made-up devices, to check the layout.
    if ($GS.DemoPage) { $GS.DemoPage | Set-Content -LiteralPath (Join-Path (Split-Path -Parent $SelfTest) 'demo-report.html') -Encoding utf8 }
    exit $code
}

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase
. (Join-Path $PSScriptRoot 'GhostScout.Settings.ps1')
. (Join-Path $PSScriptRoot 'GhostScout.Lists.ps1')

# The console is hidden, so a startup problem has to be shown some other way.
trap {
    $text = "$($_.Exception.Message)`n`n$($_.InvocationInfo.PositionMessage)"
    if ($Snapshot) { $text | Set-Content -LiteralPath (Join-Path $Snapshot 'snapshot-error.txt') }
    else { [void][Windows.MessageBox]::Show($text, 'GhostScout could not start', 'OK', 'Error') }
    exit 1
}

if (-not $Snapshot) {
    $isFirst = $false
    $mutex = [Threading.Mutex]::new($true, 'Local\GhostScout', [ref]$isFirst)
    if (-not $isFirst) { [void][Windows.MessageBox]::Show('GhostScout is already open.', 'GhostScout'); exit 0 }
}

[xml]$xaml = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'GhostScout.xaml') -Raw
$window = [Windows.Markup.XamlReader]::Load([Xml.XmlNodeReader]::new($xaml))
$c = @{}   # every named control in the window
foreach ($node in $xaml.SelectNodes('//*[@*[local-name()="Name" and namespace-uri()="http://schemas.microsoft.com/winfx/2006/xaml"]]')) {
    $n = $node.GetAttribute('Name', 'http://schemas.microsoft.com/winfx/2006/xaml')
    $found = $window.FindName($n)
    if ($found) { $c[$n] = $found }
}
$iconFile = Join-Path $PSScriptRoot 'GhostScout.ico'
if (Test-Path -LiteralPath $iconFile) { $window.Icon = [Windows.Media.Imaging.BitmapFrame]::Create([uri]$iconFile, 'None', 'OnLoad') }

$window.Add_SourceInitialized({
    # Own taskbar button. If this fails, the app still works.
    try {
        . (Join-Path $PSScriptRoot 'GhostScout.Taskbar.ps1')
        [GhostTaskbar]::SetWindow([Windows.Interop.WindowInteropHelper]::new($window).Handle, $GhostAppId)
    }
    catch {
        Add-Line "Taskbar icon: $($_.Exception.Message)" 'Yellow'
        if ($Snapshot) { "$($_.Exception.Message)" | Set-Content -LiteralPath (Join-Path $Snapshot 'taskbar-note.txt') }
    }
})

$sync = [hashtable]::Synchronized(@{
    Queue = [Collections.Concurrent.ConcurrentQueue[object]]::new(); Status = ''; Percent = 0.0; Cancel = $false
})
$ui = @{ Clients = @(); LastClient = ''; LastResult = $null; Details = $null; Runspace = $null; Shell = $null; Handle = $null; Done = $null; Pending = $false; LastFolder = ''; Vendors = $false; TempView = '' }

#region ---------- Look ----------

$brush = @{}
foreach ($pair in @{ Gray = '#A9DDB8'; Green = '#00FF66'; Yellow = '#FFD24A'; Red = '#FF6B5E'; Dim = '#5E8F6C' }.GetEnumerator()) {
    $brush[$pair.Key] = [Windows.Media.BrushConverter]::new().ConvertFromString($pair.Value)
}

function Start-Rain {
    # Falling glyphs. Windows animates these itself, so a scan never slows them down (or the reverse).
    $c.Rain.Children.Clear()
    $glyphs = (0xFF71..0xFF9D | ForEach-Object { [string][char]$_ }) + '0', '1', '2', '3', '5', '7', '8', '9', ':', '=', '+'
    $width = [math]::Max(1200, [int]$c.Root.ActualWidth)
    $height = [math]::Max(800, [int]$c.Root.ActualHeight)
    for ($x = 4; $x -lt $width; $x += 22) {
        $count = Get-Random -Minimum 12 -Maximum 30
        $t = [Windows.Controls.TextBlock]::new()
        $t.Text = (1..$count | ForEach-Object { Get-Random -InputObject $glyphs }) -join "`n"
        $t.FontSize = 15
        $t.LineHeight = 18
        $t.Opacity = (Get-Random -Minimum 40 -Maximum 90) / 100
        $g = [Windows.Media.LinearGradientBrush]::new()
        $g.StartPoint = [Windows.Point]::new(0, 0)
        $g.EndPoint = [Windows.Point]::new(0, 1)
        foreach ($stop in @(@('#0000FF66', 0.0), @('#FF00A844', 0.55), @('#FF00FF66', 0.93), @('#FFE6FFEE', 1.0))) {
            $g.GradientStops.Add([Windows.Media.GradientStop]::new([Windows.Media.ColorConverter]::ConvertFromString($stop[0]), $stop[1]))
        }
        $t.Foreground = $g
        $move = [Windows.Media.TranslateTransform]::new()
        $t.RenderTransform = $move
        [Windows.Controls.Canvas]::SetLeft($t, $x)
        [void]$c.Rain.Children.Add($t)
        $seconds = Get-Random -Minimum 9 -Maximum 24
        $fall = [Windows.Media.Animation.DoubleAnimation]::new()
        $fall.From = - ($count * 18)
        $fall.To = $height
        $fall.Duration = [Windows.Duration]::new([timespan]::FromSeconds([double]$seconds))
        $fall.BeginTime = [timespan]::FromSeconds([double](0 - (Get-Random -Minimum 0 -Maximum $seconds)))
        $fall.RepeatBehavior = [Windows.Media.Animation.RepeatBehavior]::Forever
        $move.BeginAnimation([Windows.Media.TranslateTransform]::YProperty, $fall)
    }
}

function Add-Line([string]$Text, [string]$Color = 'Gray') {
    $run = [Windows.Documents.Run]::new("$(Get-Date -Format 'HH:mm:ss')  $Text")
    $run.Foreground = if ($brush[$Color]) { $brush[$Color] } else { $brush.Gray }
    if ($c.Console.Inlines.Count) { $c.Console.Inlines.Add([Windows.Documents.LineBreak]::new()) }
    $c.Console.Inlines.Add($run)
    $c.ConsoleScroll.ScrollToEnd()
}

function Show-Page([string]$Name) {
    foreach ($p in 'PageScan', 'PageConfirm', 'PageResult', 'PageDetails', 'PageSites', 'PageImport', 'PageTools') {
        $c[$p].Visibility = if ($p -eq $Name) { 'Visible' } else { 'Collapsed' }
    }
}

function Show-Error([string]$Text) {
    Add-Line $Text 'Red'
    if (-not $Snapshot) { [void][Windows.MessageBox]::Show($window, $Text, 'GhostScout', 'OK', 'Warning') }
}

function Set-VendorState([bool]$Ready) {
    $ui.Vendors = $Ready
    $c.TxtVendor.Text = if ($Ready) { 'VENDOR LIST  ready' } else { 'VENDOR LIST  missing' }
    $c.TxtVendor.Foreground = if ($Ready) { $brush.Green } else { $brush.Yellow }
}

#endregion

#region ---------- Running engine steps in the background ----------

function Start-Work([string]$Command, [hashtable]$Arguments, [scriptblock]$Done) {
    if ($ui.Handle) { return }
    $sync.Cancel = $false
    $ps = [powershell]::Create()
    $ps.Runspace = $ui.Runspace
    [void]$ps.AddCommand($Command)
    if ($Arguments) { [void]$ps.AddParameters($Arguments) }
    $ui.Shell = $ps
    $ui.Done = $Done
    $ui.Handle = $ps.BeginInvoke()
    $c.Work.IsEnabled = $false
    $c.Nav.IsEnabled = $false
    $c.ProgressRow.Visibility = 'Visible'
}

function Receive-Queue {
    $item = $null
    while ($sync.Queue.TryDequeue([ref]$item)) { Add-Line $item.Text $item.Color }
}

function Update-Work {
    Receive-Queue
    if (-not $ui.Handle) { return }
    $c.Progress.Value = $sync.Percent
    $c.TxtProgress.Text = if ($sync.Cancel) { 'Stopping...' } elseif ($sync.Status) { $sync.Status } else { 'Working...' }
    if (-not $ui.Handle.IsCompleted) { return }

    $problem = ''
    $out = @()
    try { $out = @($ui.Shell.EndInvoke($ui.Handle)) }
    catch {
        $e = $_.Exception
        while ($e.InnerException) { $e = $e.InnerException }
        $problem = $e.Message
    }
    $ui.Shell.Dispose()
    $done = $ui.Done
    $ui.Shell = $null; $ui.Handle = $null; $ui.Done = $null
    $c.Work.IsEnabled = $true
    $c.Nav.IsEnabled = $true
    $c.ProgressRow.Visibility = 'Collapsed'
    Receive-Queue
    if ($problem -eq 'Cancelled.') { Add-Line 'Stopped. Nothing was saved.' 'Yellow'; return }
    if ($problem) { Show-Error $problem; return }
    if ($done) { & $done $out }
}

#endregion

#region ---------- Pages ----------

function Update-AdapterList {
    $c.LstAdapter.Items.Clear()
    if ($Snapshot) {
        $item = [Windows.Controls.ListBoxItem]::new()
        $item.Content = 'Ethernet   192.0.2.50/24   1 Gbps'; $item.Tag = 0
        [void]$c.LstAdapter.Items.Add($item)
        $c.LstAdapter.SelectedIndex = 0
        return
    }
    try {
        foreach ($a in @(Get-NetAdapter -Physical | Where-Object { "$($_.Status)" -eq 'Up' -and "$($_.PhysicalMediaType)" -notmatch '802\.11|Wireless|BlueTooth' })) {
            $ip = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)[0]
            $item = [Windows.Controls.ListBoxItem]::new()
            $item.Content = "$($a.Name)   $(if ($ip) { "$($ip.IPAddress)/$($ip.PrefixLength)" } else { 'no address yet' })   $($a.LinkSpeed)"
            $item.Tag = [int]$a.ifIndex
            [void]$c.LstAdapter.Items.Add($item)
        }
    }
    catch { Add-Line "Could not read the network connections: $($_.Exception.Message)" 'Red' }
    if ($c.LstAdapter.Items.Count) { $c.LstAdapter.SelectedIndex = 0; $c.TxtNoCable.Visibility = 'Collapsed' }
    else { $c.TxtNoCable.Visibility = 'Visible' }
}

function Show-Results($Result) {
    if ($Result.Clients) { Set-ClientList $Result.Clients }
    $ui.LastFolder = $Result.Folder
    $c.GridDevices.ItemsSource = [object[]]@($Result.Devices)
    $ui.LastResult = $Result
    $count = @($Result.Devices).Count
    $word = if ($count -eq 1) { 'DEVICE' } else { 'DEVICES' }
    $isImport = $Result.Kind -eq 'Import'
    $c.TxtResultTitle.Text = if ($isImport) { "$count $word ADDED" } else { "$count $word FOUND" }
    # Listen-only and Government scans hear very little, so offer the firewall's list right here.
    $thin = -not $isImport -and ($Result.WhatRan -in 'Listened', 'Read this computer only' -or $Result.Mode -eq 'Government')
    $c.ResultTip.Visibility = if ($thin) { 'Visible' } else { 'Collapsed' }
    $c.TxtResultTip.Text = "$(if ($count -eq 1) { 'Only 1 device was' } else { "Only $count devices were" }) seen from this port. Add the firewall's list to fill in the rest. Nothing gets scanned."
    $sw = @($Result.Switches | Where-Object { $_ })
    $c.TxtResultSwitch.Text = if ($isImport) { "Now part of $($Result.Client), $($Result.Site). Open the site report to see everything together." } elseif ($sw) { ($sw | ForEach-Object { "Switch $($_.Name)   port $($_.Port)   VLAN $($_.VLAN)   $($_.Address)" }) -join "`n" } else { 'No switch announced itself on this port.' }
    Show-Page 'PageResult'
}

function Set-Choices($Box, $Items) {
    # Fills a dropdown and keeps whatever is typed in it.
    $text = $Box.Text
    $Box.ItemsSource = [string[]]@($Items | Where-Object { $_ } | Select-Object -Unique)
    $Box.Text = $text
}

function Get-Section([string]$Radio) { if ($c[$Radio].IsChecked) { 'Government' } else { 'Standard' } }

function Update-ClientBox($Box, [string]$Section) {
    Set-Choices $Box @($ui.Clients | Where-Object { $_.Section -eq $Section } | ForEach-Object { $_.Client } | Sort-Object -Unique | Sort-Object { $_ -notin $GsSettings.MyNetwork, $GsSettings.MyPractice }, { $_ })
}

function Update-SiteBox($Box, [string]$Client, [string]$Section) {
    # The client's own sites first, then common site names.
    $own = @($ui.Clients | Where-Object { $_.Client -eq $Client -and $_.Site } | ForEach-Object { $_.Site } | Sort-Object)
    Set-Choices $Box (@($own) + $GsSiteIdeas[$Section])
}

function Set-ClientList($Clients) {
    $ui.Clients = @($Clients | Where-Object { $_ })
    Update-ClientBox $c.CmbClient (Get-Section 'ModeGov')
    Update-ClientBox $c.CmbImpClient (Get-Section 'ImpGov')
    $names = @($ui.Clients | ForEach-Object { $_.Client } | Sort-Object -Unique | Sort-Object { $_ -notin $GsSettings.MyNetwork, $GsSettings.MyPractice }, { $_ })
    Set-Choices $c.CmbEditClient $names
    Set-Choices $c.CmbMoveClient $names
}

function Test-SensitiveClient([string]$Client) { [bool]@($ui.Clients | Where-Object { $_.Client -eq $Client.Trim() -and $_.Sensitive -eq 'Yes' }).Count }

function Update-ForClient([string]$Client) {
    Update-SiteBox $c.CmbSite $Client (Get-Section 'ModeGov')
    if (Test-SensitiveClient $Client) {
        $c.ScYes.IsChecked = $true
        $c.TxtSensitiveHint.Text = "$Client is marked as having restricted equipment, so Yes is already picked. Only change it for a separate office network."
    }
    else { $c.TxtSensitiveHint.Text = '' }
}

function Select-Client([string]$Client) {
    # Refreshing the list re-selects the same client. Only a real change clears the site.
    if (-not $Client -or $Client -eq $ui.LastClient) { return }
    $ui.LastClient = $Client
    $c.CmbSite.Text = ''
    Update-ForClient $Client
}

function Get-PlugText {
    $what = "$($c.CmbBrand.Text.Trim()) $($c.CmbDevice.Text.Trim())".Trim()
    @($c.CmbArea.Text.Trim(), $what, $c.CmbPort.Text.Trim() | Where-Object { $_ }) -join ', '
}

function Show-Confirm($Info) {
    $ui.Pending = $true
    $gov = $Info.Mode -eq 'Government'
    $c.TxtConfirmNet.Text = $Info.Subnet
    $c.TxtConfirmWhat.Text = if ($gov) {
        "Government mode: ping only, one address at a time, up to $($Info.Max). Type the addresses you have approval for."
    } else {
        "Standard mode: ping each address, then check $($Info.Ports) common ports, names, web page titles and certificates. No logins."
    }
    $c.TxtRange.Text = $Info.Range
    $c.TxtScan.Text = ''
    $c.TxtRangeError.Text = ''
    $c.BtnScanGo.IsEnabled = $false
    Show-Page 'PageConfirm'
    [void]$c.TxtRange.Focus()
}

function Complete-Scan([string]$Range, [string]$Confirm) {
    Start-Work 'Complete-GsScan' @{ Range = $Range; Confirm = $Confirm } {
        param($Out)
        $ui.Pending = $false
        Show-Results $Out[-1]
    }
}

function Start-Scan {
    $missing = @()
    $gov = [bool]$c.ModeGov.IsChecked
    if (-not $c.CmbClient.Text.Trim()) { $missing += 'client' }
    if (-not $c.CmbSite.Text.Trim()) { $missing += 'site' }
    if (-not ($c.CmbArea.Text.Trim() -or $c.CmbDevice.Text.Trim())) { $missing += 'area or device' }
    if (-not $c.CmbPort.Text.Trim()) { $missing += 'port' }
    if ($gov -and -not $c.TxtApprover.Text.Trim()) { $missing += 'approver' }
    if ($gov -and -not $c.TxtTicket.Text.Trim()) { $missing += 'ticket number' }
    $sensitive = if ($c.ScNo.IsChecked) { 'No' } elseif ($c.ScYes.IsChecked) { 'Yes' } elseif ($c.ScUnsure.IsChecked) { 'Not sure' } else { '' }
    if (-not $sensitive) { $missing += 'restricted equipment answer' }
    if (-not $c.LstAdapter.SelectedItem) { $missing += 'wired connection' }
    if ($missing) { $c.TxtFormError.Text = "Still needed: $($missing -join ', ')"; return }
    $c.TxtFormError.Text = ''
    $confirmed = $false
    if ($sensitive -eq 'No' -and ($gov -or (Test-SensitiveClient $c.CmbClient.Text))) {
        $a = [Windows.MessageBox]::Show($window, "You answered No for $($c.CmbClient.Text.Trim()), a client that may have restricted equipment.`n`nIs this port on a separate network with no restricted equipment, and are you sure?`n`nIf you are not sure, press No. GhostScout will then let you change the answer.", 'Confirm: no restricted equipment', 'YesNo', 'Warning', 'No')
        if ("$a" -ne 'Yes') { $c.TxtFormError.Text = 'Change the answer to Yes or Not sure to listen only.'; return }
        $confirmed = $true
    }
    Start-Work 'Start-GsScan' @{
        Mode = if ($gov) { 'Government' } else { 'Standard' }
        Client = $c.CmbClient.Text; Site = $c.CmbSite.Text; PlugPoint = (Get-PlugText); Sensitive = $sensitive; SensitiveConfirmed = $confirmed
        Approver = $c.TxtApprover.Text; Ticket = $c.TxtTicket.Text; IfIndex = $c.LstAdapter.SelectedItem.Tag
        Seconds = switch -Regex ($c.CmbListen.Text) { '^5 ' { 300 } '^15 ' { 900 } '^30 ' { 1800 } default { 80 } }
    } {
        param($Out)
        $info = $Out[-1]
        if ($info.Block) { Complete-Scan '' '' } else { Show-Confirm $info }
    }
}

function Update-SiteList {
    Start-Work 'Get-GsSite' @{} {
        param($Out)
        $c.LstSites.Items.Clear()
        foreach ($s in $Out) {
            $item = [Windows.Controls.ListBoxItem]::new()
            $tag = if ($s.Section -eq 'Government') { 'GOV' } else { 'STD' }
            $item.Content = "$tag   $($s.Client)  >  $($s.Site)     $(if ($s.Last) { "last scan $($s.Last)" } else { 'not scanned yet' })"
            $item.Foreground = if ($s.Last) { $brush.Green } else { $brush.Gray }
            $item.Tag = $s
            [void]$c.LstSites.Items.Add($item)
        }
        $c.TxtNoSites.Visibility = if ($c.LstSites.Items.Count) { 'Collapsed' } else { 'Visible' }
    }
}

function New-EditTable([string[]]$Columns, $Rows) {
    $t = [Data.DataTable]::new()
    foreach ($n in $Columns) { [void]$t.Columns.Add($n, [string]) }
    foreach ($r in $Rows) {
        $line = $t.NewRow()
        foreach ($n in $Columns) { $line[$n] = "$($r.$n)" }
        $t.Rows.Add($line)
    }
    , $t
}

function Show-Details($Info) {
    $ui.Details = @{
        Folder  = $Info.Folder
        Devices = (New-EditTable 'Key', 'IP', 'NetworkLabel', 'Name', 'Type', 'Location', 'Notes', 'Manufacturer', 'MAC' $Info.Devices)
        Nets    = (New-EditTable 'Network', 'VLAN', 'Name', 'Gateway', 'Devices' $Info.Networks)
    }
    $c.TxtDetailsTitle.Text = "$($Info.Title)".ToUpper()
    $c.GridEdit.ItemsSource = $ui.Details.Devices.DefaultView
    $c.GridNets.ItemsSource = $ui.Details.Nets.DefaultView
    Show-Page 'PageDetails'
}

function Open-Details([string]$Folder) {
    if ($Folder) { Start-Work 'Get-GsDetails' @{ Folder = $Folder } { param($Out) Show-Details $Out[-1] } }
}

function Save-Details([scriptblock]$Then) {
    foreach ($grid in $c.GridEdit, $c.GridNets) { [void]$grid.CommitEdit([Windows.Controls.DataGridEditingUnit]::Row, $true) }
    $devices = @(foreach ($r in $ui.Details.Devices.Rows) { [pscustomobject]@{ Key = "$($r['Key'])"; Name = "$($r['Name'])"; Type = "$($r['Type'])"; Location = "$($r['Location'])"; Notes = "$($r['Notes'])" } })
    $nets = @(foreach ($r in $ui.Details.Nets.Rows) { [pscustomobject]@{ Network = "$($r['Network'])"; VLAN = "$($r['VLAN'])"; Name = "$($r['Name'])" } })
    Start-Work 'Save-GsDetails' @{ Folder = $ui.Details.Folder; Devices = $devices; Networks = $nets } $Then
}

function Open-Report([string]$Folder) {
    if (-not $Folder) { return }
    Start-Work 'Export-GsReport' @{ Folder = $Folder } {
        param($Out)
        $r = $Out[-1]
        if (-not $r.Temporary) { Start-Process -FilePath $r.Path; return }
        $ui.TempView = $r.Path
        try {
            Start-Process -FilePath $r.Path
            [void][Windows.MessageBox]::Show($window, "This is a temporary readable copy of an encrypted report.`n`nPress OK when you are done reading. The copy is then deleted.", 'GhostScout', 'OK', 'Information')
        }
        finally {
            Remove-Item -LiteralPath $r.Path -Force -ErrorAction SilentlyContinue
            $ui.TempView = ''
            Add-Line 'Temporary report copy deleted.'
        }
    }
}

function Save-Csv([string]$Folder) {
    if (-not $Folder) { return }
    if ($Folder -match '\\Reports\\Government\\') {
        $a = [Windows.MessageBox]::Show($window, "This saves the device list WITHOUT encryption so IT Glue can read it.`n`nDelete it after the import. Continue?", 'GhostScout', 'YesNo', 'Warning')
        if ("$a" -ne 'Yes') { return }
    }
    Start-Work 'Export-GsCsv' @{ Folder = $Folder } $null
}

function Open-Folder([string]$Folder) {
    if ($Folder -and (Test-Path -LiteralPath $Folder)) { Start-Process -FilePath explorer.exe -ArgumentList "`"$Folder`"" }
}

#endregion

#region ---------- Buttons ----------

$c.NavScan.Add_Click({ if ($ui.Pending) { Show-Page 'PageConfirm' } else { Update-AdapterList; Show-Page 'PageScan' } })
$c.NavSites.Add_Click({ Show-Page 'PageSites'; Update-SiteList })
$c.NavImport.Add_Click({ Show-Page 'PageImport' })
$c.NavTools.Add_Click({ Show-Page 'PageTools' })

$setMode = {
    $c.GovFields.Visibility = if ($c.ModeGov.IsChecked) { 'Visible' } else { 'Collapsed' }
    $ui.LastClient = ''
    $c.CmbClient.Text = ''; $c.CmbSite.Text = ''; $c.TxtSensitiveHint.Text = ''
    foreach ($r in 'ScYes', 'ScNo', 'ScUnsure') { $c[$r].IsChecked = $false }
    Update-ClientBox $c.CmbClient (Get-Section 'ModeGov')
    Update-SiteBox $c.CmbSite '' (Get-Section 'ModeGov')
}
$c.ModeStd.Add_Checked($setMode)
$c.ModeGov.Add_Checked($setMode)
# Picking a client fills its sites. Leaving the box does the same for a typed name.
$c.CmbClient.Add_SelectionChanged({ Select-Client "$($c.CmbClient.SelectedItem)" })
$c.CmbClient.Add_LostKeyboardFocus({ Select-Client $c.CmbClient.Text.Trim() })
$updatePorts = { Set-Choices $c.CmbPort (Get-GsPortName $c.CmbBrand.Text.Trim() $c.CmbDevice.Text.Trim()) }
$c.CmbPort.Add_DropDownOpened($updatePorts)

$setImport = {
    $c.CmbImpClient.Text = ''; $c.CmbImpSite.Text = ''
    Update-ClientBox $c.CmbImpClient (Get-Section 'ImpGov')
    Update-SiteBox $c.CmbImpSite '' (Get-Section 'ImpGov')
}
$c.ImpStd.Add_Checked($setImport)
$c.ImpGov.Add_Checked($setImport)
$c.CmbImpClient.Add_SelectionChanged({ if ($c.CmbImpClient.SelectedItem) { $c.CmbImpSite.Text = ''; Update-SiteBox $c.CmbImpSite "$($c.CmbImpClient.SelectedItem)" (Get-Section 'ImpGov') } })
$c.CmbImpSource.Add_SelectionChanged({ $k = "$($c.CmbImpSource.SelectedItem)"; $c.TxtImpHelp.Text = if ($k -and $GsSources.Contains($k)) { $GsSources[$k] } else { '' } })

$c.CmbEditClient.Add_SelectionChanged({
    $pick = "$($c.CmbEditClient.SelectedItem)"
    if (-not $pick) { return }
    $row = @($ui.Clients | Where-Object { $_.Client -eq $pick })[0]
    if ($row.Section -eq 'Government') { $c.EditGov.IsChecked = $true } else { $c.EditStd.IsChecked = $true }
    $c.EditSensitive.IsChecked = $row.Sensitive -eq 'Yes'
    $c.CmbEditSite.Text = ''
    Update-SiteBox $c.CmbEditSite $pick $row.Section
})

$c.BtnRefresh.Add_Click({ Update-AdapterList })
$c.BtnStart.Add_Click({ Start-Scan })
$c.BtnCancel.Add_Click({ $sync.Cancel = $true })

$checkScan = { $c.BtnScanGo.IsEnabled = ($c.TxtScan.Text -ceq 'SCAN') -and [bool]$c.TxtRange.Text.Trim() }
$c.TxtScan.Add_TextChanged($checkScan)
$c.TxtRange.Add_TextChanged($checkScan)
$c.BtnScanGo.Add_Click({
    # The engine checks the range first. A typo comes back here with nothing sent.
    Start-Work 'Test-GsRangeText' @{ Range = $c.TxtRange.Text.Trim() } {
        param($Out)
        $c.TxtRangeError.Text = "$($Out[-1])"
        if (-not $Out[-1]) { Complete-Scan $c.TxtRange.Text.Trim() $c.TxtScan.Text }
    }
})
$c.BtnListenOnly.Add_Click({ Complete-Scan '' '' })

$c.BtnResultReport.Add_Click({ Open-Report $ui.LastFolder })
$c.BtnResultFolder.Add_Click({ Open-Folder $ui.LastFolder })
$c.BtnResultEdit.Add_Click({ Open-Details $ui.LastFolder })
$c.BtnDetailsSave.Add_Click({ Save-Details { param($Out) Open-Details $ui.Details.Folder } })
$c.BtnDetailsReport.Add_Click({ Save-Details { param($Out) Open-Report $ui.Details.Folder } })
$c.BtnSiteEdit.Add_Click({ Open-Details (Get-ScannedFolder) })
$c.CmbMoveClient.Add_SelectionChanged({
    $pick = "$($c.CmbMoveClient.SelectedItem)"
    if (-not $pick) { return }
    $row = @($ui.Clients | Where-Object { $_.Client -eq $pick })[0]
    Update-SiteBox $c.CmbMoveSite $pick $row.Section
    $c.CmbMoveSite.Text = "$($row.Site)"
})
$c.BtnSiteMove.Add_Click({
    $folder = Get-ScannedFolder
    if (-not $folder) { return }
    $s = $c.LstSites.SelectedItem.Tag
    $toClient = $c.CmbMoveClient.Text.Trim(); $toSite = $c.CmbMoveSite.Text.Trim()
    if (-not ($toClient -and $toSite)) { Add-Line 'Pick the client and site to move to.' 'Yellow'; return }
    $a = [Windows.MessageBox]::Show($window, "Move every scan from`n$($s.Client), $($s.Site)`n`nto`n$toClient, $toSite`?`n`nThe old report is deleted because it has the wrong client name. You can make a new one after the move.", 'GhostScout', 'YesNo', 'Question')
    if ("$a" -eq 'Yes') { Start-Work 'Move-GsSite' @{ Folder = $folder; Client = $toClient; Site = $toSite } { param($Out) Set-ClientList $Out; Update-SiteList } }
})
$c.BtnResultAdd.Add_Click({
    # Open the page with this scan's section, client and site already filled in.
    $r = $ui.LastResult
    if ($r.Mode -eq 'Government') { $c.ImpGov.IsChecked = $true } else { $c.ImpStd.IsChecked = $true }
    $c.CmbImpClient.Text = $r.Client
    Update-SiteBox $c.CmbImpSite $r.Client $r.Mode
    $c.CmbImpSite.Text = $r.Site
    $c.NavImport.IsChecked = $true
    Show-Page 'PageImport'
})
$c.BtnResultAgain.Add_Click({ $c.CmbPort.Text = ''; foreach ($r in 'ScYes', 'ScNo', 'ScUnsure') { $c[$r].IsChecked = $false }; Update-ForClient $c.CmbClient.Text.Trim(); Update-AdapterList; $c.NavScan.IsChecked = $true; Show-Page 'PageScan' })

function Get-ScannedFolder {
    # The picked site's folder, or a plain message when there is nothing to open yet.
    $s = if ($c.LstSites.SelectedItem) { $c.LstSites.SelectedItem.Tag }
    if (-not $s) { Add-Line 'Pick a site first.' 'Yellow'; return '' }
    if (-not $s.Last) { Add-Line "$($s.Client), $($s.Site) has not been scanned yet." 'Yellow'; return '' }
    $s.Folder
}
$c.BtnSiteReport.Add_Click({ Open-Report (Get-ScannedFolder) })
$c.BtnSiteCsv.Add_Click({ Save-Csv (Get-ScannedFolder) })
$c.BtnSiteFolder.Add_Click({ Open-Folder (Get-ScannedFolder) })
$c.BtnSiteScan.Add_Click({
    $s = if ($c.LstSites.SelectedItem) { $c.LstSites.SelectedItem.Tag }
    if (-not $s) { Add-Line 'Pick a site first.' 'Yellow'; return }
    foreach ($r in 'ScYes', 'ScNo', 'ScUnsure') { $c[$r].IsChecked = $false }
    if ($s.Section -eq 'Government') { $c.ModeGov.IsChecked = $true } else { $c.ModeStd.IsChecked = $true }
    $c.CmbClient.Text = $s.Client
    Update-ForClient $s.Client
    $c.CmbSite.Text = $s.Site
    Update-AdapterList
    $c.NavScan.IsChecked = $true
    if ($ui.Pending) { Show-Page 'PageConfirm' } else { Show-Page 'PageScan' }
})

$c.BtnBrowse.Add_Click({
    $d = [Microsoft.Win32.OpenFileDialog]::new()
    $d.Filter = 'Text or CSV|*.txt;*.csv;*.log|All files|*.*'
    if ($d.ShowDialog($window)) { $c.TxtImportFile.Text = $d.FileName }
})
$c.BtnImport.Add_Click({
    Start-Work 'Import-GsList' @{
        Path = $c.TxtImportFile.Text.Trim(); Text = $c.TxtPaste.Text; Mode = if ($c.ImpGov.IsChecked) { 'Government' } else { 'Standard' }
        Client = $c.CmbImpClient.Text; Site = $c.CmbImpSite.Text; Label = $c.CmbImpSource.Text
    } { param($Out) $c.TxtPaste.Text = ''; $c.TxtImportFile.Text = ''; Show-Results $Out[-1] }
})

$c.BtnVendor.Add_Click({ Start-Work 'Update-VendorList' @{} { param($Out) Set-VendorState $true } })
$c.BtnClientAdd.Add_Click({
    Start-Work 'Add-GsClient' @{
        Client = $c.CmbEditClient.Text; Site = $c.CmbEditSite.Text; Section = (Get-Section 'EditGov'); Sensitive = if ($c.EditSensitive.IsChecked) { 'Yes' } else { '' }
    } { param($Out) Add-Line "Saved $($c.CmbEditClient.Text.Trim()) $($c.CmbEditSite.Text.Trim())" 'Green'; Set-ClientList $Out; $c.CmbEditSite.Text = '' }
})
$c.BtnClientRemove.Add_Click({
    $name = $c.CmbEditClient.Text.Trim(); $site = $c.CmbEditSite.Text.Trim()
    if (-not $name) { Add-Line 'Pick a client first.' 'Yellow'; return }
    $what = if ($site) { "$name, $site" } else { "$name and all of its sites" }
    $a = [Windows.MessageBox]::Show($window, "Remove $what from the dropdown list?`n`nSaved scans are not deleted.", 'GhostScout', 'YesNo', 'Question')
    if ("$a" -eq 'Yes') { Start-Work 'Remove-GsClient' @{ Client = $name; Site = $site } { param($Out) Set-ClientList $Out; $c.CmbEditClient.Text = ''; $c.CmbEditSite.Text = '' } }
})
$c.BtnClientImport.Add_Click({
    $d = [Microsoft.Win32.OpenFileDialog]::new()
    $d.Filter = 'Client list|*.json;*.csv'
    if ($d.ShowDialog($window)) { Start-Work 'Import-GsClientList' @{ Path = $d.FileName } { param($Out) Set-ClientList $Out } }
})
$c.BtnMac.Add_Click({ Start-Work 'Find-GsVendor' @{ Mac = $c.TxtMac.Text } { param($Out) $c.TxtMacResult.Text = "$($Out[-1])" } })
$c.BtnTrace.Add_Click({ Start-Work 'Find-GsReport' @{ ReportId = $c.TxtTrace.Text } { param($Out) $c.TxtTraceResult.Text = "$($Out[-1])" } })
$c.BtnCert.Add_Click({
    if ($c.PwdOne.Password.Length -lt 14) { Show-Error 'Use at least 14 characters.'; return }
    if ($c.PwdOne.Password -cne $c.PwdTwo.Password) { Show-Error 'The two passwords do not match.'; return }
    $d = [Microsoft.Win32.SaveFileDialog]::new()
    $d.Filter = 'Certificate backup|*.pfx'
    $d.FileName = 'GhostScout-Reports.pfx'
    if (-not $d.ShowDialog($window)) { return }
    Start-Work 'Export-GsCertificate' @{ Path = $d.FileName; Password = $c.PwdOne.SecurePassword } $null
    $c.PwdOne.Clear(); $c.PwdTwo.Clear()
})
$c.BtnData.Add_Click({
    $folder = Join-Path $dataRoot 'Reports'
    if (Test-Path -LiteralPath $folder) { Open-Folder $folder } else { Add-Line 'No reports yet. The folder appears after the first scan.' 'Yellow' }
})
$c.BtnTest.Add_Click({
    Start-Work 'Test-GsEngine' @{} {
        param($Out)
        foreach ($r in $Out) { Add-Line "$(if ($r.Pass) { 'PASS' } else { 'FAIL' })  $($r.Name)  $($r.Detail)" $(if ($r.Pass) { 'Green' } else { 'Red' }) }
        $bad = @($Out | Where-Object { -not $_.Pass }).Count
        if ($bad) { Add-Line "$bad check(s) failed. Do not use it onsite until they are fixed." 'Red' }
        else { Add-Line "All $($Out.Count) checks passed." 'Green' }
    }
})

$window.Add_Closing({
    param($s, $e)
    if ($Snapshot) { return }
    if ($ui.Handle -or $ui.Pending) {
        $a = [Windows.MessageBox]::Show($window, 'This scan is not finished and has not been saved. Close anyway?', 'GhostScout', 'YesNo', 'Warning')
        if ("$a" -ne 'Yes') { $e.Cancel = $true; return }
        $sync.Cancel = $true
    }
    if ($ui.TempView) { Remove-Item -LiteralPath $ui.TempView -Force -ErrorAction SilentlyContinue }
})

#endregion

#region ---------- Start ----------

function Save-Snapshots {
    # Pictures of each page with made-up data, so the look can be checked without scanning anything.
    $demo = @(
        [pscustomobject]@{ Network = '192.0.2.0/24'; NetworkLabel = 'VLAN 20 - Office'; IP = '192.0.2.1'; Type = 'Firewall or gateway'; Name = 'demo-fw'; MAC = '00-11-22-33-44-01'; Manufacturer = 'SonicWall'; OpenPorts = '443 HTTPS' }
        [pscustomobject]@{ Network = '192.0.2.0/24'; NetworkLabel = 'VLAN 20 - Office'; IP = '192.0.2.20'; Type = 'Windows computer'; Name = 'DEMO-PC'; MAC = '00-11-22-33-44-02'; Manufacturer = 'Dell Inc.'; OpenPorts = '445 SMB; 3389 RDP' }
        [pscustomobject]@{ Network = '192.0.2.0/24'; NetworkLabel = 'VLAN 20 - Office'; IP = '192.0.2.40'; Type = 'Printer'; Name = 'demo-printer'; MAC = '00-11-22-33-44-03'; Manufacturer = 'Brother Industries'; OpenPorts = '80 HTTP; 9100 Raw print' }
    )
    $views = [ordered]@{
        '1-scan' = {
            $c.ModeGov.IsChecked = $true; $c.CmbClient.Text = 'Demo Agency'; Update-ForClient 'Demo Agency'
            $c.CmbSite.Text = 'Annex'; $c.CmbArea.Text = 'Server room'; $c.CmbBrand.Text = 'Cisco'; $c.CmbDevice.Text = 'Core switch'; $c.CmbPort.Text = 'Gi1/0/12'
            Show-Page 'PageScan'
        }
        '2-confirm' = { Show-Confirm ([pscustomobject]@{ Mode = 'Standard'; Subnet = '192.0.2.0/24'; Range = '192.0.2.1-192.0.2.254'; Max = 1022; Ports = 15 }) }
        '3-result' = { Show-Results ([pscustomobject]@{ Kind = 'Scan'; WhatRan = 'Listened'; Mode = 'Government'; Client = 'Demo Agency'; Site = 'Annex'; Folder = ''; Devices = $demo; Switches = @([pscustomobject]@{ Name = 'DEMO-SW1'; Port = 'Gi0/5'; VLAN = '20'; Address = '192.0.2.2' }) }) }
        '4-sites' = {
            $c.LstSites.Items.Clear()
            foreach ($line in 'GOV   Demo Agency  >  Annex     last scan 2026-01-01', 'STD   Demo Client  >  Main Office     not scanned yet') {
                $item = [Windows.Controls.ListBoxItem]::new(); $item.Content = $line; [void]$c.LstSites.Items.Add($item)
            }
            Show-Page 'PageSites'
        }
        '5-import' = { $c.CmbImpSource.SelectedItem = 'Cisco ARP table'; Show-Page 'PageImport' }
        '6-tools' = { Show-Page 'PageTools' }
        '7-tools-more' = { $c.PageTools.ScrollToEnd() }
        '8-details' = {
            Show-Details ([pscustomobject]@{ Folder = ''; Title = 'Demo Client - Main Office'
                Devices = @($demo | ForEach-Object { [pscustomobject]@{ Key = $_.MAC; IP = $_.IP; NetworkLabel = $_.NetworkLabel; Name = $_.Name; Type = $_.Type; Location = 'Server room'; Notes = ''; Manufacturer = $_.Manufacturer; MAC = $_.MAC } })
                Networks = @([pscustomobject]@{ Network = '192.0.2.0/24'; VLAN = '20'; Name = 'Office'; Gateway = '192.0.2.1 (demo-fw)'; Devices = '3' }) })
        }
        '9-wide' = { $window.Width = 1900; $window.UpdateLayout(); Start-Rain; Show-Page 'PageScan' }
    }
    foreach ($name in $views.Keys) {
        . $views[$name]
        $window.UpdateLayout()
        $window.Dispatcher.Invoke([action] { }, [Windows.Threading.DispatcherPriority]::Loaded)
        $bmp = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]$c.Root.ActualWidth, [int]$c.Root.ActualHeight, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
        $bmp.Render($c.Root)
        $png = [Windows.Media.Imaging.PngBitmapEncoder]::new()
        $png.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
        $file = [IO.File]::Create((Join-Path $Snapshot "$name.png"))
        try { $png.Save($file) } finally { $file.Dispose() }
    }
    $ui.Pending = $false

    # The open dropdown is its own small window, so it gets its own picture. A failure here is only a note.
    try {
        Show-Page 'PageScan'
        & $updatePorts
        $window.UpdateLayout()
        $popup = $c.CmbPort.Template.FindName('PART_Popup', $c.CmbPort)
        $c.CmbPort.IsDropDownOpen = $true
        $window.Dispatcher.Invoke([action] { }, [Windows.Threading.DispatcherPriority]::Loaded)
        $child = $popup.Child
        $bmp = [Windows.Media.Imaging.RenderTargetBitmap]::new([int]$child.ActualWidth, [int]$child.ActualHeight, 96, 96, [Windows.Media.PixelFormats]::Pbgra32)
        $bmp.Render($child)
        $png = [Windows.Media.Imaging.PngBitmapEncoder]::new()
        $png.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp))
        $file = [IO.File]::Create((Join-Path $Snapshot 'dropdown.png'))
        try { $png.Save($file) } finally { $file.Dispose() }
        $c.CmbPort.IsDropDownOpen = $false
    }
    catch { "Dropdown picture: $($_.Exception.Message)" | Set-Content -LiteralPath (Join-Path $Snapshot 'dropdown-note.txt') }
}

$ui.Runspace = [runspacefactory]::CreateRunspace()
$ui.Runspace.Open()
$boot = [powershell]::Create()
$boot.Runspace = $ui.Runspace
[void]$boot.AddScript('param($Engine, $Root, $Sync) . $Engine; Initialize-GhostScout $Root $Sync', $false).AddParameters(@{ Engine = $enginePath; Root = $dataRoot; Sync = $sync })
$ready = @($boot.Invoke())
if ($boot.HadErrors) { throw $boot.Streams.Error[0] }
$boot.Dispose()
Set-VendorState ([bool]$ready[-1])

$boot = [powershell]::Create()
$boot.Runspace = $ui.Runspace
$info = @($boot.AddCommand('Get-GsInfo').Invoke())[-1]
$boot.Dispose()
if ($Snapshot) { $info.Owner = 'Your Name'; $info.Copy = 'GSC-0000000000' }   # pictures carry no real names or IDs
$window.Title = "GhostScout // $($info.Owner)"
$c.TxtMark.Text = "GHOSTSCOUT // $("$($info.Owner)".ToUpper())"
$c.TxtOwner.Text = "BY $("$($info.Owner)".ToUpper())"
$c.TxtSeal.Text = "$($info.Seal) COPY  v$($info.Version)"
$c.TxtSeal.Foreground = if ($info.Seal -eq 'SIGNED') { $brush.Green } elseif ($info.Seal -eq 'MODIFIED') { $brush.Red } else { $brush.Yellow }
$c.TxtCopy.Text = $info.Copy
$window.Resources['TypeList'] = [string[]]@($info.Types)
$window.Resources['AreaList'] = [string[]]@($GsAreas)

$c.CmbListen.IsReadOnly = $true
Set-Choices $c.CmbListen @('1 minute (quick look)', '5 minutes (recommended)', '15 minutes (thorough)', '30 minutes')
$c.CmbListen.SelectedIndex = 1
Set-Choices $c.CmbArea $GsAreas
Set-Choices $c.CmbBrand $GsBrands
Set-Choices $c.CmbDevice $GsDevices
Set-Choices $c.CmbPort (Get-GsPortName '' '')
Set-Choices $c.CmbImpSource @($GsSources.Keys)
if ($Snapshot) {
    # Pictures only ever show made-up clients.
    Set-ClientList @([pscustomobject]@{ Client = 'Demo Agency'; Site = 'Annex'; Section = 'Government'; Sensitive = 'Yes' }, [pscustomobject]@{ Client = 'Demo Client'; Site = 'Main Office'; Section = 'Standard'; Sensitive = '' })
}
else {
    $boot = [powershell]::Create()
    $boot.Runspace = $ui.Runspace
    Set-ClientList @($boot.AddCommand('Get-GsClient').Invoke())
    $boot.Dispose()
}
Update-SiteBox $c.CmbSite '' 'Standard'
Update-SiteBox $c.CmbImpSite '' 'Standard'

$timer = [Windows.Threading.DispatcherTimer]::new()
$timer.Interval = [timespan]::FromMilliseconds(150)
$timer.Add_Tick({ try { Update-Work } catch { Add-Line "Window error: $($_.Exception.Message)" 'Red' } })

# Fill the whole window again after it is maximized or resized. Waits until the resizing stops.
$rainTimer = [Windows.Threading.DispatcherTimer]::new()
$rainTimer.Interval = [timespan]::FromMilliseconds(250)
$rainTimer.Add_Tick({ $rainTimer.Stop(); Start-Rain })
$c.Root.Add_SizeChanged({ if (-not $Snapshot) { $rainTimer.Stop(); $rainTimer.Start() } })

$window.Add_ContentRendered({
    Start-Rain
    if ($Snapshot) {
        try { Save-Snapshots } catch { "$($_.Exception.Message) $($_.InvocationInfo.PositionMessage)" | Set-Content -LiteralPath (Join-Path $Snapshot 'snapshot-error.txt') }
        $window.Close()
    }
})

Update-AdapterList
Show-Page 'PageScan'
Add-Line 'GhostScout ready. Nothing is sent until you confirm a scan.' 'Green'
if (-not $ui.Vendors) { Add-Line 'First time here? Open TOOLS and download the vendor list.' 'Yellow' }
if ($Snapshot) { $window.WindowStartupLocation = 'Manual'; $window.Left = -4000; $window.ShowActivated = $false; $window.ShowInTaskbar = $false }
$timer.Start()
try { [void]$window.ShowDialog() }
finally {
    $timer.Stop()
    if ($ui.Shell) { try { [void]$ui.Shell.BeginStop($null, $null) } catch { } }
    else { $ui.Runspace.Dispose() }
}

#endregion
