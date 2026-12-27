<#
    Your own details. This is the only script you need to edit. Run Setup again after changing it.
#>

# Copyright (c) 2026 Jeff Jean Gilles. MIT License. https://github.com/jgilles-azure/ghostscout

$global:GsSettings = @{
    # Shown in the window, on every report and in the watermark.
    Owner              = 'Your Name'

    # Subject of your code signing certificate, for example 'CN=My Code Signing'. Leave empty to install without signing.
    SigningCertificate = ''

    # Your own network, so you can practice without using a client's name. Its reports list this computer too.
    MyNetwork          = 'My Network'
    MyPractice         = 'My Network (Practice)'   # the same network in Government mode
    MySite             = 'Home Lab'

    # Equipment you never want scanned. If it is heard, active scanning locks.
    # Makers: a pattern matched against the vendor list, for example 'Maker One|Maker Two'.
    # Ports:  port number and the name to show, for example @{ 65001 = 'Demo protocol' }.
    RestrictedMakers   = ''
    RestrictedPorts    = @{}
}
