// ============================================================
// GGuard - automated outbound connection guard
//
// For every new outbound IPv4 TCP connection it checks:
//   1. abuse.ch Feodo Tracker C2 IP blocklist
//   2. Team Cymru bogon list (unrouted / reserved space)
//   3. Team Cymru Malware Hash Registry (MD5 of the owning
//      executable, queried over DNS)
// On a hit it creates permanent Windows Firewall block rules
// (inbound + outbound) for the remote IP.
//
// Modes:
//   GGuard.exe             self-elevates (one UAC prompt), then installs
//   GGuard.exe --install   copy to C:\ProgramData\GGuard, set Quad9 DNS,
//                            register + start a SYSTEM scheduled task
//   GGuard.exe --run       monitor loop (launched by the scheduled task)
//   GGuard.exe --uninstall remove task, rules, files; restore DHCP DNS
//
// IPv4 only. Requires .NET Framework 4.x (in-box on Windows 10/11).
// Compile with the matching build.bat (uses the built-in csc.exe).
// C# 5 syntax - the in-box framework compiler does not support newer.
// ============================================================

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

[assembly: System.Runtime.Versioning.TargetFramework(".NETFramework,Version=v4.8")]
[assembly: System.Reflection.AssemblyVersion("0.0.2.0")]

internal static class GGuard
{
    private const string InstallDir  = @"C:\ProgramData\GGuard";
    private const string ExeName     = "GGuard.exe";
    private const string TaskName    = "GGuard";
    private const string LogFile     = InstallDir + @"\GGuard.log";
    private const string BlockedFile = InstallDir + @"\blocked.txt";
    private const string HashFile    = InstallDir + @"\hashcache.txt";
    private const string FeodoFile   = InstallDir + @"\feodo.txt";
    private const string BogonFile   = InstallDir + @"\bogons.txt";

    private const string FeodoUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt";
    private const string BogonUrl = "https://www.team-cymru.org/Services/Bogons/fullbogons-ipv4.txt";

    private const string DnsPrimary   = "9.9.9.9";         // Quad9
    private const string DnsSecondary = "149.112.112.112"; // Quad9 secondary
    private const string MhrSuffix    = ".malware.hash.cymru.com";

    private const int MaliciousThreshold = 10;   // MHR detection % that convicts an exe
    private const int PollMs             = 2000;
    private const int RefreshHours       = 6;

    private static readonly HashSet<string> FeodoIps     = new HashSet<string>();
    private static readonly List<CidrRange> Bogons       = new List<CidrRange>();
    private static readonly Dictionary<string, int> HashVerdicts = new Dictionary<string, int>(); // md5 -> rate, -1 = clean/unknown
    private static readonly Dictionary<string, string> PathHashes = new Dictionary<string, string>(); // exe path -> md5
    private static readonly HashSet<string> BlockedIps   = new HashSet<string>();
    private static readonly HashSet<string> SeenIps      = new HashSet<string>();
    private static DateTime lastRefresh = DateTime.MinValue;

    // ---------------- entry point ----------------

    private static int Main(string[] args)
    {

        if (HasArg(args, "--run"))
        {
            RunMonitor();
            return 0;
        }

        if (!IsAdmin())
        {
            RelaunchElevated(HasArg(args, "--uninstall") ? "--uninstall" : "--install");
            return 0;
        }

        if (HasArg(args, "--uninstall"))
        {
            Uninstall();
            return 0;
        }

        Install();
        return 0;
    }

    private static bool HasArg(string[] args, string wanted)
    {
        foreach (string a in args) if (string.Equals(a, wanted, StringComparison.OrdinalIgnoreCase)) return true;
        return false;
    }

    private static bool IsAdmin()
    {
        WindowsIdentity id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static void RelaunchElevated(string mode)
    {
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, mode);
            psi.Verb = "runas"; // triggers the single UAC prompt
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            Console.WriteLine("Elevation cancelled or failed: " + ex.Message);
        }
    }

    // ---------------- install / uninstall ----------------

    private static void Install()
    {
        Directory.CreateDirectory(InstallDir);
        string self = Assembly.GetExecutingAssembly().Location;
        string dest = Path.Combine(InstallDir, ExeName);

        if (!string.Equals(self, dest, StringComparison.OrdinalIgnoreCase))
        {
            File.Copy(self, dest, true);
            Log("Installed executable to " + dest);
        }

        Log("Setting Quad9 DNS on active interfaces...");
        SetDns(true);

        RefreshLists(true);

        RunTool("schtasks", "/create /tn \"" + TaskName + "\" /tr \"\\\"" + dest + "\\\" --run\" /sc onstart /ru SYSTEM /rl HIGHEST /f");
        RunTool("schtasks", "/run /tn \"" + TaskName + "\"");
        Log("Scheduled task [" + TaskName + "] registered (SYSTEM, at startup) and started.");

        Console.WriteLine();
        Console.WriteLine("GGuard is installed and running.");
        Console.WriteLine("  Monitor:  starts automatically at boot (no more UAC prompts)");
        Console.WriteLine("  Log:      " + LogFile);
        Console.WriteLine("  Removal:  " + dest + " --uninstall");
        if (Environment.UserInteractive)
        {
            Console.WriteLine();
            Console.WriteLine("Press any key to close.");
            try { Console.ReadKey(true); } catch { }
        }
    }

    private static void Uninstall()
    {
        RunTool("schtasks", "/delete /tn \"" + TaskName + "\" /f");
        Log("Scheduled task removed.");

        if (File.Exists(BlockedFile))
        {
            foreach (string line in File.ReadAllLines(BlockedFile))
            {
                string ip = line.Split('\t')[0].Trim();
                if (ip.Length == 0) continue;
                RunTool("netsh", "advfirewall firewall delete rule name=\"GGuard_Block_" + ip + "_Out\"");
                RunTool("netsh", "advfirewall firewall delete rule name=\"GGuard_Block_" + ip + "_In\"");
            }
            Log("Firewall rules removed.");
        }

        SetDns(false);
        Log("DNS restored to DHCP.");

        string self = Assembly.GetExecutingAssembly().Location;
        foreach (string f in new string[] { BlockedFile, HashFile, FeodoFile, BogonFile })
        {
            try { if (File.Exists(f)) File.Delete(f); } catch { }
        }
        Log("Uninstall complete. Delete " + InstallDir + " manually to remove the executable and log.");
        Console.WriteLine("GGuard uninstalled. Delete " + InstallDir + " to finish cleanup.");
        if (Environment.UserInteractive) { Console.WriteLine("Press any key to close."); try { Console.ReadKey(true); } catch { } }
    }

    private static void SetDns(bool useQuad9)
    {
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up) continue;
            NetworkInterfaceType t = ni.NetworkInterfaceType;
            if (t != NetworkInterfaceType.Ethernet && t != NetworkInterfaceType.Wireless80211) continue;

            string name = ni.Name;
            if (useQuad9)
            {
                RunTool("netsh", "interface ip set dns name=\"" + name + "\" static " + DnsPrimary + " primary");
                RunTool("netsh", "interface ip add dns name=\"" + name + "\" " + DnsSecondary + " index=2");
                Log("  " + name + " -> Quad9 (" + DnsPrimary + ", " + DnsSecondary + ")");
            }
            else
            {
                RunTool("netsh", "interface ip set dns name=\"" + name + "\" dhcp");
                Log("  " + name + " -> DHCP");
            }
        }
    }

    // ---------------- monitor loop ----------------

    private static void RunMonitor()
    {
        Directory.CreateDirectory(InstallDir);
        LoadState();
        RefreshLists(true);
        Log("GGuard monitor started (pid " + Process.GetCurrentProcess().Id + ").");

        while (true)
        {
            try
            {
                if ((DateTime.UtcNow - lastRefresh).TotalHours >= RefreshHours) RefreshLists(false);
                CheckConnections();
            }
            catch (Exception ex)
            {
                Log("ERROR in loop: " + ex.Message);
            }
            System.Threading.Thread.Sleep(PollMs);
        }
    }

    private static void LoadState()
    {
        if (File.Exists(BlockedFile))
            foreach (string line in File.ReadAllLines(BlockedFile))
            {
                string ip = line.Split('\t')[0].Trim();
                if (ip.Length > 0) BlockedIps.Add(ip);
            }

        if (File.Exists(HashFile))
            foreach (string line in File.ReadAllLines(HashFile))
            {
                string[] parts = line.Split('\t');
                int rate;
                if (parts.Length == 2 && int.TryParse(parts[1], out rate))
                    HashVerdicts[parts[0]] = rate;
            }
    }

    private static void CheckConnections()
    {
        foreach (TcpRowInfo row in GetTcpRows())
        {
            if (row.State != 3 && row.State != 5) continue; // SYN_SENT or ESTABLISHED only
            string ip = row.RemoteIp;

            if (BlockedIps.Contains(ip) || SeenIps.Contains(ip)) continue;

            IPAddress addr;
            if (!IPAddress.TryParse(ip, out addr)) continue;
            if (IsPrivateOrLocal(addr)) { SeenIps.Add(ip); continue; }

            // 1. Feodo C2 list
            if (FeodoIps.Contains(ip))
            {
                TryBlock(ip, "Feodo C2 list");
                SeenIps.Add(ip);
                continue;
            }

            // 2. Bogon / reserved space
            if (IsBogon(addr))
            {
                TryBlock(ip, "bogon/reserved address");
                SeenIps.Add(ip);
                continue;
            }

            // 3. Malware Hash Registry on the owning executable
            string exePath = GetProcessPath(row.OwningPid);
            if (exePath == null) continue; // process gone or protected; retry next pass

            string hash = HashOfFile(exePath);
            if (hash == null) { SeenIps.Add(ip); continue; }

            int rate;
            if (!HashVerdicts.TryGetValue(hash, out rate))
            {
                rate = QueryMhr(hash);
                HashVerdicts[hash] = rate;
                try { File.AppendAllText(HashFile, hash + "\t" + rate + Environment.NewLine); } catch { }
            }

            if (rate >= MaliciousThreshold)
            {
                TryBlock(ip, "MHR " + rate + "% detection: " + exePath);
            }
            else if (rate >= 0)
            {
                Log("INFO " + ip + " owned by " + exePath + " (MHR " + rate + "% - below threshold)");
            }
            SeenIps.Add(ip);
        }
    }

    private static void TryBlock(string ip, string reason)
    {
        if (BlockedIps.Contains(ip)) return;
        RunTool("netsh", "advfirewall firewall add rule name=\"GGuard_Block_" + ip + "_Out\" dir=out action=block remoteip=" + ip);
        RunTool("netsh", "advfirewall firewall add rule name=\"GGuard_Block_" + ip + "_In\" dir=in action=block remoteip=" + ip);
        BlockedIps.Add(ip);
        Log("BLOCK " + ip + " (" + reason + ")");
        try { File.AppendAllText(BlockedFile, ip + "\t" + reason + Environment.NewLine); } catch { }
    }

    // ---------------- blocklists ----------------

    private static void RefreshLists(bool force)
    {
        if (!force && (DateTime.UtcNow - lastRefresh).TotalHours < RefreshHours) return;
        lastRefresh = DateTime.UtcNow;

        if (DownloadList(FeodoUrl, FeodoFile))
        {
            FeodoIps.Clear();
            foreach (string line in File.ReadAllLines(FeodoFile))
            {
                string s = line.Trim();
                if (s.Length == 0 || s.StartsWith("#")) continue;
                FeodoIps.Add(s.Split(new char[] { ' ', '\t' })[0]);
            }
            Log("Feodo list loaded: " + FeodoIps.Count + " C2 IPs.");
        }

        if (DownloadList(BogonUrl, BogonFile))
        {
            Bogons.Clear();
            foreach (string line in File.ReadAllLines(BogonFile))
            {
                string s = line.Trim();
                if (s.Length == 0 || s.StartsWith("#")) continue;
                CidrRange r;
                if (CidrRange.TryParse(s.Split(new char[] { ' ', '\t' })[0], out r)) Bogons.Add(r);
            }
            Log("Bogon list loaded: " + Bogons.Count + " ranges.");
        }
    }

    private static bool DownloadList(string url, string dest)
    {
        try
        {
            using (WebClient wc = new WebClient())
            {
                string content = wc.DownloadString(url);
                if (content.Length > 0) { File.WriteAllText(dest, content); return true; }
            }
        }
        catch (Exception ex)
        {
            Log("WARN download failed for " + url + " (" + ex.Message + ")");
        }
        // Fall back to a previously downloaded copy
        return File.Exists(dest);
    }

    // ---------------- Team Cymru Malware Hash Registry (DNS TXT) ----------------

    private static int QueryMhr(string md5)
    {
        try
        {
            List<string> txts = DnsQueryTxt(md5 + MhrSuffix, DnsPrimary, 3000);
            foreach (string txt in txts)
            {
                // Format: "<unix-timestamp> <detection-percent>"
                string[] parts = txt.Trim().Split(' ');
                int rate;
                if (parts.Length >= 2 && int.TryParse(parts[parts.Length - 1], out rate)) return rate;
            }
        }
        catch { }
        return -1; // unknown / not listed
    }

    private static byte[] BuildDnsQuery(string qname, ushort qtype)
    {
        MemoryStream ms = new MemoryStream();
        BinaryWriter w = new BinaryWriter(ms);
        ushort id = (ushort)new Random().Next(0, 0xFFFF);
        w.Write(ToBE(id));          // id
        w.Write(ToBE((ushort)0x0100)); // standard query, recursion desired
        w.Write(ToBE((ushort)1));   // qdcount
        w.Write(ToBE((ushort)0));   // ancount
        w.Write(ToBE((ushort)0));   // nscount
        w.Write(ToBE((ushort)0));   // arcount
        foreach (string label in qname.Split('.'))
        {
            byte[] lb = Encoding.ASCII.GetBytes(label);
            w.Write((byte)lb.Length);
            w.Write(lb);
        }
        w.Write((byte)0);
        w.Write(ToBE(qtype));       // qtype
        w.Write(ToBE((ushort)1));   // qclass IN
        return ms.ToArray();
    }

    private static ushort ToBE(ushort v) { return (ushort)((v >> 8) | (v << 8)); }

    private static int SkipDnsName(byte[] buf, int pos)
    {
        while (pos < buf.Length)
        {
            byte len = buf[pos];
            if (len == 0) return pos + 1;
            if ((len & 0xC0) == 0xC0) return pos + 2; // compression pointer
            pos += 1 + len;
        }
        return pos;
    }

    private static List<string> DnsQueryTxt(string qname, string server, int timeoutMs)
    {
        List<string> results = new List<string>();
        using (UdpClient udp = new UdpClient())
        {
            udp.Client.ReceiveTimeout = timeoutMs;
            udp.Connect(server, 53);
            byte[] query = BuildDnsQuery(qname, 16);
            udp.Send(query, query.Length);
            IPEndPoint ep = new IPEndPoint(IPAddress.Any, 0);
            byte[] resp = udp.Receive(ref ep); // throws SocketException on timeout

            int rcode = resp[3] & 0x0F;
            if (rcode != 0) return results; // NXDOMAIN etc -> unknown

            int ancount = (resp[6] << 8) | resp[7];
            int pos = SkipDnsName(resp, 12) + 4; // skip header + question

            for (int i = 0; i < ancount && pos + 10 <= resp.Length; i++)
            {
                pos = SkipDnsName(resp, pos);
                int type   = (resp[pos] << 8) | resp[pos + 1];
                int rdlen  = (resp[pos + 8] << 8) | resp[pos + 9];
                int rdstart = pos + 10;
                if (type == 16) // TXT: sequence of length-prefixed strings
                {
                    int p = rdstart;
                    StringBuilder sb = new StringBuilder();
                    while (p < rdstart + rdlen)
                    {
                        int slen = resp[p++];
                        sb.Append(Encoding.ASCII.GetString(resp, p, slen));
                        p += slen;
                    }
                    results.Add(sb.ToString());
                }
                pos = rdstart + rdlen;
            }
        }
        return results;
    }

    // ---------------- helpers ----------------

    private static string GetProcessPath(int pid)
    {
        try
        {
            using (Process p = Process.GetProcessById(pid))
            {
                return p.MainModule.FileName;
            }
        }
        catch { return null; }
    }

    private static string HashOfFile(string path)
    {
        string cached;
        if (PathHashes.TryGetValue(path, out cached)) return cached;
        try
        {
            using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (MD5 md5 = MD5.Create())
            {
                byte[] h = md5.ComputeHash(fs);
                StringBuilder sb = new StringBuilder();
                foreach (byte b in h) sb.Append(b.ToString("x2"));
                string hash = sb.ToString();
                PathHashes[path] = hash;
                return hash;
            }
        }
        catch { return null; }
    }

    private static bool IsPrivateOrLocal(IPAddress ip)
    {
        byte[] b = ip.GetAddressBytes();
        if (b.Length != 4) return true;
        if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
        if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
        if (b[0] == 192 && b[1] == 168) return true;
        if (b[0] == 169 && b[1] == 254) return true;
        if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true; // CGNAT
        if (b[0] >= 224) return true;                              // multicast / reserved
        return false;
    }

    private static bool IsBogon(IPAddress ip)
    {
        uint v = CidrRange.ToUInt(ip);
        foreach (CidrRange r in Bogons)
            if ((v & r.Mask) == r.Network) return true;
        return false;
    }

    private static string RunTool(string file, string args)
    {
        try
        {
            ProcessStartInfo psi = new ProcessStartInfo(file, args);
            psi.UseShellExecute = false;
            psi.CreateNoWindow = true;
            psi.RedirectStandardOutput = true;
            psi.RedirectStandardError = true;
            using (Process p = Process.Start(psi))
            {
                string outp = p.StandardOutput.ReadToEnd();
                p.WaitForExit(15000);
                return outp;
            }
        }
        catch (Exception ex) { return "ERR " + ex.Message; }
    }

    private static void Log(string message)
    {
        string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " " + message;
        Console.WriteLine(line);
        try { File.AppendAllText(LogFile, line + Environment.NewLine); } catch { }
    }

    // ---------------- TCP table (IP Helper API) ----------------

    private class TcpRowInfo
    {
        public uint State;
        public string RemoteIp;
        public int OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved);

    [StructLayout(LayoutKind.Sequential)]
    private struct TcpRow
    {
        public uint State;
        public uint LocalAddr;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)] public byte[] LocalPortBytes;
        public uint RemoteAddr;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 4)] public byte[] RemotePortBytes;
        public uint OwningPid;
    }

    private static List<TcpRowInfo> GetTcpRows()
    {
        List<TcpRowInfo> rows = new List<TcpRowInfo>();
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2 /* AF_INET */, 5 /* TCP_TABLE_OWNER_PID_ALL */, 0);
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return rows;
            int count = Marshal.ReadInt32(buf);
            int rowSize = Marshal.SizeOf(typeof(TcpRow));
            for (int i = 0; i < count; i++)
            {
                IntPtr rowPtr = new IntPtr(buf.ToInt64() + 4 + (i * rowSize));
                TcpRow row = (TcpRow)Marshal.PtrToStructure(rowPtr, typeof(TcpRow));
                TcpRowInfo info = new TcpRowInfo();
                info.State = row.State;
                info.RemoteIp = new IPAddress(BitConverter.GetBytes(row.RemoteAddr)).ToString();
                info.OwningPid = (int)row.OwningPid;
                rows.Add(info);
            }
        }
        finally { Marshal.FreeHGlobal(buf); }
        return rows;
    }

    // ---------------- CIDR range ----------------

    private struct CidrRange
    {
        public uint Network;
        public uint Mask;

        public static uint ToUInt(IPAddress ip)
        {
            byte[] b = ip.GetAddressBytes();
            return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        }

        public static bool TryParse(string cidr, out CidrRange range)
        {
            range = new CidrRange();
            string[] parts = cidr.Split('/');
            if (parts.Length != 2) return false;
            IPAddress ip;
            int prefix;
            if (!IPAddress.TryParse(parts[0], out ip)) return false;
            if (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > 32) return false;
            uint mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
            range.Network = ToUInt(ip) & mask;
            range.Mask = mask;
            return true;
        }
    }
}
