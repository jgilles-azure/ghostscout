<#
    Checks GhostScout, installs it for your account only, tests it, and adds shortcuts.
    Needs no administrator rights and changes no security settings.
    Everything it finds is written to setup-log.txt next to this file.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$final = Join-Path $env:LOCALAPPDATA 'GhostScout\App'
$app = Join-Path $env:LOCALAPPDATA 'GhostScout\App-new'   # tested here first, so a failed update leaves the installed copy alone
$log = Join-Path $here 'setup-log.txt'
$scripts = 'GhostScout.ps1', 'GhostScout.Settings.ps1', 'GhostScout.Engine.ps1', 'GhostScout.Report.ps1', 'GhostScout.Listen.ps1', 'GhostScout.Lists.ps1', 'GhostScout.Taskbar.ps1'
$other = 'GhostScout.xaml', 'GhostScout.ico'

function Get-Setting([string]$Name) {
    # Reads one value from the settings file as text, without running the file.
    $m = Select-String -LiteralPath (Join-Path $here 'GhostScout.Settings.ps1') -Pattern "^\s*$Name\s*=\s*'([^']*)'" | Select-Object -First 1
    if ($m) { $m.Matches[0].Groups[1].Value } else { '' }
}

function Say([string]$Text, [string]$Color = 'Gray') {
    Write-Host "  $Text" -ForegroundColor $Color
    Add-Content -LiteralPath $log -Value $Text -Encoding utf8
}

Set-Content -LiteralPath $log -Value "GhostScout setup $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')" -Encoding utf8
$pwsh = (Get-Command pwsh.exe -CommandType Application | Select-Object -First 1).Source
Say "PowerShell $($PSVersionTable.PSVersion), policy $(Get-ExecutionPolicy), $pwsh"

try {
    # GhostScout has to be closed, or Windows will not let its files be replaced.
    $open = $null
    while ([Threading.Mutex]::TryOpenExisting('Local\GhostScout', [ref]$open)) {
        $open.Dispose()
        Write-Host '  GhostScout is still open. Close it, then press Enter here.' -ForegroundColor Yellow
        if ((Read-Host '  (or type Q to stop)') -eq 'q') { throw 'GhostScout was still open. Nothing was changed.' }
    }

    # 1. Syntax. Nothing is installed or signed if a file does not parse.
    $broken = 0
    foreach ($f in $scripts) {
        $tokens = $null; $errors = $null
        [void][Management.Automation.Language.Parser]::ParseFile((Join-Path $here $f), [ref]$tokens, [ref]$errors)
        foreach ($e in $errors) { $broken++; Say "SYNTAX  $f line $($e.Extent.StartLineNumber): $($e.Message)" 'Red' }
        if (-not $errors) { Say "PASS  $f has no syntax errors" 'Green' }
    }
    if ($broken) { throw 'Syntax errors found. Nothing was installed.' }

    # 2. Copy to your own profile, and sign if you have a code signing certificate.
    if (Test-Path -LiteralPath $app) { Remove-Item -LiteralPath $app -Recurse -Force }
    New-Item -ItemType Directory -Path $app -Force | Out-Null
    foreach ($f in $scripts + $other) {
        Copy-Item -LiteralPath (Join-Path $here $f) -Destination $app -Force
        Unblock-File -LiteralPath (Join-Path $app $f)
    }
    $signer = Get-Setting 'SigningCertificate'
    $cert = if ($signer) { Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object { $_.Subject -eq $signer } | Select-Object -First 1 }
    if ($cert) {
        foreach ($f in $scripts) {
            $path = Join-Path $app $f
            $sig = Set-AuthenticodeSignature -LiteralPath $path -Certificate $cert -HashAlgorithm SHA256 -TimestampServer 'http://timestamp.digicert.com'
            if ("$($sig.Status)" -ne 'Valid') { throw "Signing $f gave: $($sig.Status) $($sig.StatusMessage)" }
        }
        Say "PASS  Signed with $($cert.Subject)" 'Green'
    }
    else { Say 'No code signing certificate on this computer, so the files are not signed.' 'Yellow' }

    # 3. Engine self-test. No network traffic.
    $testFile = Join-Path $here 'selftest-log.txt'
    Remove-Item -LiteralPath $testFile -Force -ErrorAction SilentlyContinue
    & $pwsh -NoProfile -File (Join-Path $app 'GhostScout.ps1') -SelfTest $testFile 2>&1 | ForEach-Object { Say "$_" 'Yellow' }
    $testCode = $LASTEXITCODE
    if (Test-Path -LiteralPath $testFile) {
        foreach ($line in (Get-Content -LiteralPath $testFile)) { Say $line $(if ($line -like 'FAIL*') { 'Red' } else { 'Green' }) }
    }
    if ($testCode -ne 0) { throw 'The self-test did not pass, so no shortcut was made.' }

    # 4. Open the window off screen and take a picture of each page, using made-up data.
    $pics = Join-Path $here 'Screens'
    New-Item -ItemType Directory -Path $pics -Force | Out-Null
    Get-ChildItem -LiteralPath $pics -File | Remove-Item -Force
    & $pwsh -NoProfile -File (Join-Path $app 'GhostScout.ps1') -Snapshot $pics 2>&1 | ForEach-Object { Say "$_" 'Yellow' }
    $problem = Join-Path $pics 'snapshot-error.txt'
    if (Test-Path -LiteralPath $problem) { throw "The window has a problem: $(Get-Content -LiteralPath $problem -Raw)" }
    $made = @(Get-ChildItem -LiteralPath $pics -Filter '?-*.png').Count
    if ($made -ne 9) { throw "The window test made $made of 9 pictures." }
    Say 'PASS  Window opens and all pages draw' 'Green'

    $note = Join-Path $pics 'taskbar-note.txt'
    if (Test-Path -LiteralPath $note) { Say "NOTE  Taskbar icon (window): $(Get-Content -LiteralPath $note -Raw)" 'Yellow' }

    # Every check passed, so this version replaces the installed one.
    New-Item -ItemType Directory -Path $final -Force | Out-Null
    foreach ($f in $scripts + $other) {
        $from = Join-Path $app $f; $to = Join-Path $final $f
        if ((Test-Path -LiteralPath $to) -and (Get-FileHash -LiteralPath $from).Hash -eq (Get-FileHash -LiteralPath $to).Hash) { continue }
        Copy-Item -LiteralPath $from -Destination $to -Force
    }
    Remove-Item -LiteralPath $app -Recurse -Force -ErrorAction SilentlyContinue
    $app = $final
    Say 'PASS  New version put in place' 'Green'

    # 5. Starting client list, only if this computer does not have one yet
    $listFrom = Join-Path $here 'clients.csv'
    $listTo = Join-Path $env:LOCALAPPDATA 'GhostScout\clients.csv'
    if (Test-Path -LiteralPath $listTo) { Say 'PASS  Kept your existing client list' 'Green' }
    elseif (Test-Path -LiteralPath $listFrom) {
        Copy-Item -LiteralPath $listFrom -Destination $listTo
        Say "PASS  Client list added: $(@(Import-Csv -LiteralPath $listTo).Count) entries" 'Green'
    }

    # Your own network, kept apart from the clients: once in Standard, once in Government for practice
    . (Join-Path $app 'GhostScout.Engine.ps1')
    [void](Initialize-GhostScout (Join-Path $env:LOCALAPPDATA 'GhostScout') $null)
    $netFrom = Join-Path $here 'my-networks.json'
    $mySite = Get-Setting 'MySite'
    foreach ($own in @(@((Get-Setting 'MyNetwork'), 'Standard', ''), @((Get-Setting 'MyPractice'), 'Government', 'Yes'))) {
        $client, $section, $sensitive = $own
        if (-not ($client -and $mySite)) { continue }
        if (-not @(Get-GsClient | Where-Object { $_.Client -eq $client }).Count) {
            [void](Add-GsClient $client $mySite $section $sensitive)
            Say "PASS  Added $client, $mySite to the $section list" 'Green'
        }
        $folder = Get-SiteFolder $section $client $mySite
        $saved = Join-Path $folder $(if ($section -eq 'Government') { 'site-details.json.cms' } else { 'site-details.json' })
        if ((Test-Path -LiteralPath $netFrom) -and -not (Test-Path -LiteralPath $saved)) {
            New-Item -ItemType Directory -Path $folder -Force | Out-Null
            Save-SiteDetails $folder (Get-Content -LiteralPath $netFrom -Raw | ConvertFrom-Json -AsHashtable)
            if ((Read-SiteDetails $folder).Networks.Count -lt 1) { throw "The VLAN names for $client could not be read back." }
            Say "PASS  Saved the VLAN names for $client" 'Green'
            if ($section -eq 'Government') { Say 'NOTE  Back up the Government certificate under Tools. Encrypted reports cannot be opened without it.' 'Yellow' }
        }
    }

    # 6. Shortcuts
    . (Join-Path $app 'GhostScout.Taskbar.ps1')
    $shell = New-Object -ComObject WScript.Shell
    foreach ($place in [Environment]::GetFolderPath('Desktop'), [Environment]::GetFolderPath('Programs')) {
        $link = $shell.CreateShortcut((Join-Path $place 'GhostScout.lnk'))
        $link.TargetPath = $pwsh
        $link.Arguments = "-NoProfile -WindowStyle Hidden -File `"$(Join-Path $app 'GhostScout.ps1')`""
        $link.WorkingDirectory = $app
        $link.IconLocation = Join-Path $app 'GhostScout.ico'
        $link.WindowStyle = 7
        $link.Description = 'GhostScout network discovery'
        $link.Save()
        try { [GhostTaskbar]::SetShortcut((Join-Path $place 'GhostScout.lnk'), $GhostAppId) }
        catch { Say "NOTE  Taskbar icon (shortcut): $($_.Exception.Message)" 'Yellow' }
        Say "PASS  Shortcut: $(Join-Path $place 'GhostScout.lnk')" 'Green'
    }
    Say 'DONE  GhostScout is installed.' 'Green'
}
catch { Say "STOPPED  $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" 'Red' }
