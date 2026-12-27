# GhostScout

![PowerShell 7](https://img.shields.io/badge/PowerShell-7.2%2B-5391FE?logo=powershell&logoColor=white)
![Windows](https://img.shields.io/badge/Windows-11-0078D4)
![License: MIT](https://img.shields.io/badge/License-MIT-0b6b34)

**Plug into a network, listen, and get a clean discovery report: every device, sorted by VLAN and type.**

GhostScout is a Windows app for onsite network discovery. It listens before it sends anything, and it stays listen-only wherever equipment must not be scanned.

![GhostScout device list for a site](images/devices.png)

> Every name, address and device in this repository is made up.

## Why I built it

Onsite discovery usually means running an IP scanner, taking photos, and typing up the results by hand. A normal scanner has two problems:

- It lists addresses. It doesn't tell you what a device is or where it belongs.
- It isn't safe everywhere. Even a light scan can disrupt older or fragile equipment.

## What it does

| Step | How | Sends traffic? |
|---|---|---|
| Finds the switch and port you are on | LLDP and CDP | No |
| Hears devices on the network | ARP, DHCP, mDNS, SSDP, NetBIOS, vendor broadcasts, and traffic on a mirror port | No |
| Recognizes equipment you never want scanned | Your own list of makers and ports | No |
| Scans the subnet | Ping, 18 common ports, web titles, certificates | Only after you type `SCAN` |
| Adds other VLANs | Paste an ARP or DHCP list from a firewall, switch or server | No |

The report puts each VLAN in its own section, with devices grouped by type and the same columns every time.

![Sample report](images/sample-report.png)

Nothing active starts until you confirm it:

![Confirm scan page](images/confirm-scan.png)

## Two modes

| | Standard | Government |
|---|---|---|
| For | Regular offices | Public sites |
| Active scan | Whole subnet, after confirmation | Only addresses you type, ping only |
| Approval | Confirmation | Approver and ticket number are recorded |
| Saved scans | Local folder | Encrypted with a certificate |

## Safety design

- **One function decides whether scanning is allowed.** The app and the self-test use the same one.
- **"Yes" or "Not sure" to the restricted equipment question means listen-only**, in both modes. Hearing equipment on your never-scan list locks it too.
- **Checks never leave the confirmed range.** Devices overheard on other VLANs are listed, not contacted.
- **Least privilege.** Only the listener runs as administrator. It is a small separate script.
- **Content is not kept.** From ordinary traffic it reads the first 64 bytes, then keeps the sender and the service port.
- **No logins.** It never tries a password and never changes a device.
- **Traceable reports.** Each report has an ID, so a copy can be traced to when and where it was made.

## How it fits together

```mermaid
flowchart LR
    U[You] --> W[Window<br/>GhostScout.ps1]
    W --> E[Engine<br/>safety rules + scanning]
    E -->|one Windows prompt| L[Listener<br/>only part run as admin]
    L -->|announcements + senders| E
    E --> R[Report<br/>grouped by VLAN]
    R --> S[(Standard<br/>local folder)]
    R --> G[(Government<br/>encrypted)]
```

| File | What it is |
|---|---|
| `GhostScout.Settings.ps1` | Your name, signing certificate, own network and never-scan list. The only script to edit |
| `GhostScout.ps1`, `GhostScout.xaml` | The window |
| `GhostScout.Engine.ps1` | Scanning, safety rules and self-test |
| `GhostScout.Listen.ps1` | The listener |
| `GhostScout.Report.ps1` | Device list, report and CSV |
| `GhostScout.Lists.ps1` | Dropdown choices |
| `Setup.cmd`, `Setup.ps1` | Checks the code, runs the self-test, installs for your account only |

## Install

Needs Windows and PowerShell 7.2 or later.

1. Download the code and unzip it into a local folder.
2. Optional: put your name in `GhostScout.Settings.ps1`. Copy `clients.sample.csv` to `clients.csv` and `my-networks.sample.json` to `my-networks.json`, then edit them.
3. Read the scripts, then double-click `Setup.cmd`. If your execution policy is AllSigned, set your signing certificate in the settings file first.
4. Open GhostScout, go to **TOOLS**, and download the vendor list. Active scanning stays off without it.

Setup runs more than 60 checks on made-up data and installs only if they all pass.

## Use it responsibly

**Only use GhostScout on networks you own or have written permission to assess.** Scans can trigger security alerts, and reports describe a network in detail, so keep them private. Its safety checks can miss equipment. They back up your own judgment and don't replace it.

## Limits

- On a normal switch port you only hear broadcasts and announcements. A mirror (SPAN) port shows every active device.
- Device types are worked out from evidence and can be wrong. You can correct them in the app.
- Tested so far on a home lab with several VLANs.
- The watermark and report IDs show where a report came from. They do not stop copying.

## Lessons learned

| Problem | Fix |
|---|---|
| Port checks reached devices overheard on other VLANs | Checks now only use the confirmed range, and a self-test covers it |
| A router showed up once per VLAN | Devices are grouped by MAC address |
| Repeated mDNS credited names to the router | Names go to the address inside the answer, not to the sender |
| A failed update could break the installed app | Setup tests a new version in a separate folder first |

## Next

- App password with encryption for all saved scans
- Read-only SNMP for switch port maps
- Comparing a site with its last visit

---

Built with [Claude](https://claude.ai) as a coding assistant. I set the requirements and safety rules, and tested it on my own network.

© 2026 [Jeff Jean Gilles](https://github.com/jgilles-azure) · [LinkedIn](https://www.linkedin.com/in/jeff-jean-gilles-965297183) · [MIT License](LICENSE): you may reuse this, but keep my copyright notice.

Independent project, not affiliated with or endorsed by Microsoft or any other company named here. Product names belong to their owners.
