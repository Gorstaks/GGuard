# GGuard

GGuard checks public IPv4 TCP connections on Windows and adds persistent firewall blocks when a reputation check matches. It polls about every two seconds. A connection can send data or close before GGuard sees it. IPv6 and UDP traffic are outside this check.

## What installation changes

Running GGuard.exe requests administrator access. It copies files under `C:\ProgramData\GGuard`, switches active network interfaces to Quad9 DNS and registers a startup task running as SYSTEM. Record any custom DNS settings first.

The monitor uses the Feodo Tracker IP list, Team Cymru bogon information and the Team Cymru Malware Hash Registry. A lookup can disclose an executable's MD5 fingerprint through DNS. A hit can add inbound and outbound rules for the entire remote IP. That can block legitimate sites sharing an address. A miss cannot establish safety.

## Check or remove it

- Inspect the GGuard task in Task Scheduler and review `C:\ProgramData\GGuard\GGuard.log`. Check Windows Firewall if a site stops working.
- Run `GGuard.exe --uninstall` as administrator to remove the task, product rules and files. DNS returns to automatic configuration. Restore earlier manual addresses yourself if necessary.
- For the implementation and build command, see [GGuard.cs](GGuard.cs) and [build.bat](build.bat). The program targets Windows and .NET Framework 4.x.

## Legal disclaimer

Use connection monitoring only on systems you have permission to administer. IP lists can miss threats or block shared addresses used by legitimate services. Keep a way to restore network access.

This project is provided as is. To the extent permitted by law, the authors and contributors disclaim warranties and liability for harm arising from its use. This notice does not change any applicable license or limit rights that the law protects.
