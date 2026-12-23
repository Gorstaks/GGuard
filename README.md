# GGuard

GGuard is a small Windows program that watches every new outgoing connection your PC makes, checks the remote IP address against public lists of known-bad addresses, and blocks the bad ones with Windows Firewall. It runs quietly in the background as a SYSTEM service, so once it's installed you never have to think about it.

## The problem it solves

Antivirus software tries to catch bad *files*. But a lot of malware only becomes obvious when it starts *talking* - calling home to a command-and-control (C2) server, downloading a payload, or sending your data somewhere it shouldn't go. At that point the damage may already be done.

GGuard takes the opposite approach: it doesn't care what a program looks like, it cares where it connects to. If anything on your machine - malware, a shady installer, a compromised legitimate app - tries to reach an IP that security researchers already know is bad, the connection dies before it goes anywhere.

## How it works, step by step

1. Every 2 seconds, GGuard asks Windows for the list of active TCP connections (the same list `netstat` shows you).
2. For each new outgoing connection, it looks at the remote IP address. Private and local addresses (your home network, localhost, etc.) are skipped - GGuard only cares about traffic going out to the public internet.
3. The IP is then checked against three sources, in order:

**Check 1 - The Feodo Tracker blocklist (abuse.ch)**
Feodo Tracker is a free, well-known list of IP addresses currently being used as botnet command-and-control servers (Emotet, Dridex, TrickBot and friends). It's maintained by abuse.ch and updated constantly. If the IP is on this list, something on your PC is trying to talk to a crime server. Blocked.

**Check 2 - The Team Cymru bogon list**
"Bogons" are IP addresses that should never appear on the public internet - unassigned space, reserved ranges, addresses no ISP was ever given. Legitimate servers don't live there. Attackers use them for scanning, spoofing, and staging infrastructure. If your PC is connecting to an address that officially shouldn't exist, that's a red flag. Blocked.

**Check 3 - The Team Cymru Malware Hash Registry**
This one looks at the *program* that opened the connection, not just the destination. GGuard takes the executable file that owns the connection, computes its MD5 hash (a fingerprint of the file), and asks Team Cymru's registry - over DNS, so it's fast - whether that fingerprint is a known piece of malware. The answer comes back as a detection percentage. If 10% or more of the antivirus engines that have seen this file call it malware, GGuard blocks the connection. If the file is unknown or mostly clean, the connection is allowed and the verdict is cached so it never asks twice for the same file.

4. When a check hits, GGuard creates two permanent Windows Firewall rules (one outbound, one inbound) for that IP. "Permanent" means the block survives reboots, even if GGuard itself isn't running. The IP is also written to `blocked.txt` so it's never processed twice.
5. Both blocklists are re-downloaded every 6 hours, because the Feodo list in particular changes daily.

## Why these design choices (the reasoning)

**Why watch connections instead of scanning files?**
Because connection data is cheap and hard to fake. A piece of malware can change its file contents to dodge antivirus, but if it wants to do its job it *has* to connect somewhere, and the destination IP is right there in the TCP table for anyone to read. This catches things that file scanning misses, including legitimate programs that got compromised.

**Why block the IP with Windows Firewall instead of killing the connection?**
Killing a connection only lasts a moment - the program just reconnects. A firewall rule is enforced by the operating system itself, permanently, for every program, whether GGuard is running or not. It also blocks traffic *in both directions*, so the bad host can't initiate contact either.

**Why set Quad9 as the DNS server?**
GGuard needs DNS it can trust for two reasons. First, the Malware Hash Registry is queried *over* DNS, so it needs a resolver that doesn't filter those queries. Second, Quad9 (9.9.9.9) itself blocks known-malicious domain names, which adds a free extra layer of protection on top of the IP checks. On uninstall, your DNS is set back to automatic (DHCP).

**Why a scheduled task running as SYSTEM instead of a tray app?**
So there is exactly one UAC prompt in the tool's entire life: the one when you first run the installer. After that it starts automatically at boot with full privileges, needs no logged-in user, shows no window, and can't be killed by anything running at normal user level.

**Why one .cs file and no installer, NuGet packages, or Visual Studio project?**
So you can read the whole thing in one sitting and know exactly what runs on your machine. Security tools that phone home deserve extra scrutiny, so the entire program is ~450 lines with zero dependencies, built with the C# compiler that already ships inside Windows. `build.bat` calls it directly - no downloads, no toolchains, no build servers you have to trust.

**Why does the DNS query code build raw packets by hand?**
.NET Framework's built-in DNS resolver can't do TXT lookups to a specific server, and TXT records to Quad9 are exactly what the Malware Hash Registry needs. So GGuard constructs the ~50-byte UDP packet itself. It looks intimidating; it's just a header, the name split into labels, and a record type at the end.

## Install

1. Build it (see below), or grab a prebuilt `GGuard.exe` from the releases.
2. Double-click `GGuard.exe`. You'll get one UAC prompt. Approve it.
3. Done. It copies itself to `C:\ProgramData\GGuard`, downloads the blocklists, sets Quad9 DNS, registers a scheduled task that starts at boot, and starts monitoring immediately.

## Uninstall

Run `GGuard.exe --uninstall` (it will re-elevate itself). This:

- Deletes the scheduled task
- Deletes every firewall rule GGuard ever created
- Restores your DNS to automatic (DHCP)
- Deletes its cache and blocklist files

Afterwards, delete `C:\ProgramData\GGuard` manually to remove the executable and the log.

## Building from source

You don't need Visual Studio. You don't need anything, actually - the compiler ships with Windows:

```
build.bat
```

That calls `csc.exe` from the in-box .NET Framework 4.x and produces `GGuard.exe` next to the source. Works on any Windows 10/11 machine out of the box.

## What it changes on your system (full transparency)

| Change | Where | Removed by uninstall? |
|---|---|---|
| Copies itself | `C:\ProgramData\GGuard\GGuard.exe` | No - delete folder manually |
| Log file | `C:\ProgramData\GGuard\GGuard.log` | No - kept for your records |
| Firewall rules | Named `GGuard_Block_<ip>_Out` / `_In` | Yes |
| DNS servers | Quad9 on active Ethernet/Wi-Fi interfaces | Yes (back to DHCP) |
| Scheduled task | `GGuard`, runs at startup as SYSTEM | Yes |
| Cache files | `blocked.txt`, `hashcache.txt`, `feodo.txt`, `bogons.txt` in the install dir | Yes |

## Limitations

- **IPv4 only.** IPv6 connections are not monitored.
- **TCP only.** UDP traffic is not monitored.
- If a download of a blocklist fails, GGuard keeps using the last copy it has, so a network outage doesn't silently disable protection.
- The hash registry check relies on Team Cymru having seen the file before. Brand-new malware won't have a verdict - but checks 1 and 2 still apply to wherever it connects.

## Data sources

- [Feodo Tracker](https://feodotracker.abuse.ch/) - abuse.ch botnet C2 IP blocklist
- [Team Cymru Bogon Reference](https://www.team-cymru.com/bogon-reference) - unrouted/reserved IP ranges
- [Team Cymru Malware Hash Registry](https://www.team-cymru.com/mhr) - malware detection rates by file hash
- [Quad9](https://quad9.net/) - DNS resolver with built-in malicious domain blocking
