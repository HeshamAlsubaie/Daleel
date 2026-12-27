using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DaleelGui
{
    public enum Severity { High, Medium, Low }

    public class Rule
    {
        public string Id, Name, Why, Next;
        public Severity Level;
        public string[] Techniques = new string[0];
        public string AttackText { get { return Attack.Labels(Techniques); } }
        public readonly List<Source> Sources = new List<Source>();
        public Func<IEnumerable<KeyValuePair<Row, int>>> Finish;

        public Rule On(string artifact, string columns, Func<string[], Row, int> match) { Sources.Add(new Source { Artifact = artifact, Columns = columns.Split(','), Match = match }); return this; }
        public Rule On(string artifact, string columns, Regex rx) { return On(artifact, columns, (c, r) => Array.FindIndex(c, x => rx.IsMatch(x))); }
    }

    public class Source { public string Artifact; public string[] Columns; public Func<string[], Row, int> Match; }

    public class Lead
    {
        public Rule Rule;
        public List<Row> Rows = new List<Row>();
        public int Total;
        public string Key;
        public string Decision = "", Reason = "", DecidedBy = "", DecidedUtc = "";
        public const int MaxRows = 500;
    }

    public class LeadScan
    {
        public List<Lead> Leads = new List<Lead>();
        public List<string> Checked = new List<string>(), NotChecked = new List<string>(), Problems = new List<string>();
    }

    public static class RuleSet
    {
        public const string Version = "3";

        static Regex Rx(string p) { return new Regex(p, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled, TimeSpan.FromSeconds(2)); }

        static readonly Regex RiskyMail = new Regex(@"\.(exe|scr|com|pif|jse?|vbs|vbe|wsf|hta|iso|img|vhdx?|lnk|url|one|docm|dotm|xlsm|xlsb|xlam|pptm|bat|cmd|ps1|msi|chm|rdp|jar|dll|cpl)$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        static readonly Regex Drop = Rx(@"\\(Temp|Tmp|Downloads|PerfLogs|\$Recycle\.Bin|Users\\Public)\\");
        static readonly Regex UserPath = Rx(@"\\(Temp|Tmp|Downloads|PerfLogs|\$Recycle\.Bin|Users\\Public|AppData)\\");
        static readonly Regex Encoded = Rx(@"(powershell|pwsh)[^|]{0,200}?\s[-/](e|ec|en|enc|enco\w*)\s+['""]?[A-Za-z0-9+/=]{16,}");
        static readonly Regex LolBin = Rx(@"mshta[^|]{0,60}(https?:|javascript:|vbscript:)|regsvr32[^|]{0,120}/i:\s*https?:|rundll32[^|]{0,60}javascript:|certutil[^|]{0,120}-urlcache|bitsadmin[^|]{0,120}/transfer");
        const string Fetch = @"(DownloadString|DownloadFile|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)", Exec = @"(\biex\b|Invoke-Expression)";
        static readonly Regex FetchRun = Rx(Fetch + @"[\s\S]{0,300}" + Exec + "|" + Exec + @"[\s\S]{0,300}" + Fetch);
        static readonly Regex Destroy = Rx(@"vssadmin[^|]{0,40}\sdelete\s+shadows|shadowcopy[^|]{0,60}\sdelete|wbadmin[^|]{0,40}\sdelete|bcdedit[^|]{0,120}(recoveryenabled\s+no|ignoreallfailures)|wevtutil[^|]{0,20}\s(cl|clear-log)\s|\bClear-EventLog\b|fsutil[^|]{0,20}\susn\s+deletejournal");
        static readonly Regex DefenderCmd = Rx(@"(Set|Add)-MpPreference[^|;]{0,200}-(Disable\w+\s+(\$?true|1)\b|Exclusion\w+)");
        static readonly Regex DoubleExt = Rx(@"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp4|zip)\s*\.(exe|scr|com|pif|bat|cmd|vbs|hta)$");
        static readonly Regex Flip = new Regex("[\u202D\u202E]", RegexOptions.CultureInvariant);
        static readonly Regex SysName = Rx(@"\\(svchost|lsass|services|csrss|winlogon|smss|wininit|spoolsv|taskhostw|explorer)\.exe$");
        static readonly Regex SysHome = Rx(@"\\Windows\\(System32|SysWOW64|WinSxS|explorer\.exe)");
        static readonly Regex Userinit = Rx(@"^""?([a-z]:\\windows\\system32\\|%systemroot%\\system32\\|%windir%\\system32\\)?userinit(\.exe)?""?\s*,?\s*$");
        static readonly Regex Shell = Rx(@"^""?([a-z]:\\windows\\|%systemroot%\\|%windir%\\)?explorer\.exe""?\s*,?\s*$");
        static readonly Regex Access = Rx(@"^(sethc|utilman|osk|magnify|narrator|displayswitch|atbroker)\.exe$");
        static readonly Regex ShellCmd = Rx(@"%COMSPEC%|\bcmd(\.exe)?""?\s+/c|\bpowershell");
        static readonly Regex Param3 = Rx(@"\bParam3=([^\s|]+)");
        static readonly Regex Locked = Rx(@"\.(docx?|xlsx?|pptx?|pdf|jpe?g|png|zip|csv|accdb|mdb|sql|pst|dwg)\.([a-z0-9_\-]{2,16})$");
        static readonly HashSet<string> NormalExt = new HashSet<string>(new[] { "tmp", "temp", "lnk", "bak", "crdownload", "partial", "part", "download", "zip", "gz", "old", "xml", "js", "css", "json", "txt", "pdf", "html", "htm", "url", "log", "identifier", "png", "jpg", "opdownload" }, StringComparer.OrdinalIgnoreCase);

        public static bool IsPublicIp(string s)
        {
            IPAddress a;
            if (string.IsNullOrEmpty(s) || !IPAddress.TryParse(s.Trim(), out a)) return false;
            byte[] b = a.GetAddressBytes();
            if (b.Length == 16)
            {
                if (b.Take(10).All(x => x == 0) && b[10] == 0xFF && b[11] == 0xFF) b = b.Skip(12).ToArray();
                else return !(IPAddress.IsLoopback(a) || b.All(x => x == 0) || (b[0] & 0xFE) == 0xFC || (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) || b[0] == 0xFF);
            }
            return !(b[0] == 0 || b[0] == 10 || b[0] == 127 || b[0] >= 224 || (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 192 && b[1] == 168) || (b[0] == 169 && b[1] == 254) || (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
        }

        static Rule Events(Rule r, string log, string ids) { return Events(r, log, ids, (d, x) => 1); }

        static Rule Events(Rule r, string log, string ids, Func<string[], Row, int> more)
        {
            var set = new HashSet<string>(ids.Split(','));
            return r.On("EventLogs", "Log,EventId,Details,SourceIP,LogonType,User", (c, x) => c[0].Equals(log, StringComparison.OrdinalIgnoreCase) && set.Contains(c[1]) ? more(c, x) : -1);
        }

        static Rule Commands(Rule r, Regex rx)
        {
            r.On("PSHistory", "Command", rx).On("Processes", "CommandLine", rx).On("Autoruns", "Command", rx).On("ScheduledTasks", "Actions", rx).On("Services", "ImagePath", rx).On("UserMRU", "Value", rx).On("StartupInfo", "CommandLine", rx);
            Func<string[], Row, int> m = (c, x) => rx.IsMatch(c[2]) ? 2 : -1;
            Events(r, "Security", "4688,4697", m); Events(r, "Sysmon", "1", m); Events(r, "PowerShell", "4103,4104", m); Events(r, "Windows PowerShell", "400", m); Events(r, "System", "7045", m);
            return r;
        }

        static Rule Names(Rule r, Regex rx)
        {
            foreach (string s in "Prefetch:Executable|MFT:FileName|UsnJrnl:FileName|BrowserHistory:DownloadPath|LNKFiles:TargetPath|RecycleBin:OriginalPath|BAM_DAM:Path|PCA:Path|Amcache:Path|Processes:Path".Split('|'))
                r.On(s.Split(':')[0], s.Split(':')[1], rx);
            return r;
        }

        public static List<Rule> Create()
        {
            var all = new List<Rule>();
            Func<string, Severity, string, string, string, Rule> add = (id, sev, name, why, next) => { var r = new Rule { Id = id, Level = sev, Name = name, Why = why, Next = next }; all.Add(r); return r; };

            Events(Events(add("log-cleared", Severity.High, "Event log was cleared", "Windows recorded that the Security log (event 1102) or another log (event 104) was cleared. This removes earlier evidence.", "Find who was logged on at that time. Administrators and setup tools sometimes clear logs for normal reasons."), "Security", "1102"), "System", "104");

            Commands(add("anti-recovery", Severity.High, "Command that deletes backups or logs", "A recorded command deletes shadow copies, backups, event logs or the USN journal, or turns off recovery. Ransomware often does this just before encrypting.", "Check what ran just before and after. Backup software can also delete old shadow copies."), Destroy);

            Rule svc = add("service-user-folder", Severity.High, "Service runs from a user folder", "A service program is in Temp, Downloads, AppData, Public or the Recycle Bin. Normal services are installed in Program Files or Windows.", "Check the file's signature and hash, and when the service was created.")
                .On("Services", "ImagePath,ServiceDll,Start", (c, r) => c[2] == "Disabled" ? -1 : UserPath.IsMatch(c[0]) ? 0 : UserPath.IsMatch(c[1]) ? 1 : -1);
            Func<string[], Row, int> badService = (c, r) => UserPath.IsMatch(c[2]) || ShellCmd.IsMatch(c[2]) ? 2 : -1;
            Rule inst = add("service-install", Severity.High, "Suspicious service was installed", "A new service was installed that runs from a user folder or starts a command shell. Tools such as PsExec-style remote execution leave this trace.", "Check the account, the time and any remote logon just before it.");
            Events(Events(inst, "System", "7045", badService), "Security", "4697", badService);

            add("signature-broken", Severity.High, "Service file does not match its signature", "Windows reports HashMismatch: the file was changed after it was signed.", "Compare the SHA-256 with a clean copy of the same version.")
                .On("Services", "Signature", (c, r) => c[0].StartsWith("HashMismatch", StringComparison.OrdinalIgnoreCase) ? 0 : -1);
            add("service-unsigned", Severity.Medium, "Automatic service is not signed", "The service starts with Windows and its program has no signature. On an image this rule is not used, because signatures stored in Windows catalogs cannot be checked there.", "Many small or older products are unsigned. Look at the path, install date and hash.")
                .On("Services", "Signature,Start", (c, r) => c[0] == "NotSigned" && (c[1] == "Auto" || c[1] == "Boot" || c[1] == "System") ? 0 : -1);

            add("ifeo-access", Severity.High, "Accessibility tool was replaced (sign-in backdoor)", "A debugger is set for a tool that can be opened from the sign-in screen, such as sethc.exe. This gives a command prompt without a password.", "Check the command and when the registry key was last changed.")
                .On("Autoruns", "Category,Name,Command", (c, r) => c[0] == "IFEO-Debugger" && Access.IsMatch(c[1]) ? 2 : -1);
            add("ifeo", Severity.Medium, "A program is redirected to another program", "An Image File Execution Options debugger starts a different program whenever this one is opened.", "Developer tools and Process Explorer use this normally.")
                .On("Autoruns", "Category,Name,Command", (c, r) => c[0] == "IFEO-Debugger" && !Access.IsMatch(c[1]) ? 2 : -1);
            add("winlogon", Severity.High, "Windows sign-in programs were changed", "Shell or Userinit is not the Windows default, or a rarely used Winlogon value is set. These programs run at every sign-in.", "Kiosk systems change the shell on purpose.")
                .On("Autoruns", "Category,Name,Command", (c, r) => c[0] == "Winlogon" && !(c[1].Equals("Shell", StringComparison.OrdinalIgnoreCase) ? Shell : c[1].Equals("Userinit", StringComparison.OrdinalIgnoreCase) ? Userinit : Flip).IsMatch(c[2]) ? 2 : -1);
            add("autorun-drop", Severity.Medium, "Program starts automatically from a drop folder", "A Run key, Startup item or scheduled task starts something in Temp, Downloads, Public or the Recycle Bin.", "Check the file, its signature and when the entry was created.")
                .On("Autoruns", "Category,Command", (c, r) => (c[0] == "RunKey" || c[0] == "StartupFolder") && Drop.IsMatch(c[1]) ? 1 : -1).On("ScheduledTasks", "Actions", Drop);
            add("wmi", Severity.Medium, "WMI event consumer", "A permanent WMI consumer can run a command when something happens on the computer. It leaves no Run key or service.", "SCM Event Log Consumer is the Windows default and is not reported. Some management tools add their own.")
                .On("Autoruns", "Category,Name,Command,Location", (c, r) => c[0] == "WMI-Consumer" && c[3] != "OBJECTS.DATA" && c[1] != "SCM Event Log Consumer" ? 1 : -1);

            Commands(add("ps-encoded", Severity.Medium, "Encoded PowerShell command", "The command text is hidden with Base64 encoding.", "Decode it. Management tools also use encoded commands."), Encoded);
            Commands(add("ps-download-run", Severity.High, "PowerShell downloads and runs code", "One command both downloads something and executes it, so the code may never be saved to disk.", "Check the address. Some installers use the same method."), FetchRun);
            Commands(add("lolbin", Severity.High, "Windows tool used to fetch or run remote code", "mshta, regsvr32, rundll32, certutil or bitsadmin was used in a way that is rare in normal work.", "Check the address or script in the command."), LolBin);

            Events(add("defender-off", Severity.High, "Defender real-time protection was turned off", "Defender recorded event 5001.", "Installing another antivirus product also does this."), "Windows Defender", "5001");
            Events(add("defender-found", Severity.High, "Defender detected malware", "Defender recorded a detection, or an action that failed (events 1116 to 1119).", "Check the file path and whether the action succeeded."), "Windows Defender", "1116,1117,1118,1119");
            Rule excl = add("defender-exclusion", Severity.Medium, "Defender exclusion or protection was changed", "An exclusion was added or removed, or a command changed Defender protection. Excluded folders are not scanned.", "Compare it with the organisation's own exclusions.");
            Events(Commands(excl, DefenderCmd), "Windows Defender", "5007", (c, r) => c[2].IndexOf("\\Exclusions\\", StringComparison.OrdinalIgnoreCase) >= 0 ? 2 : -1);

            Rule rdp = add("rdp-public", Severity.High, "Remote Desktop from a public address", "A Remote Desktop connection came from an address outside private networks.", "Confirm whether this computer should accept Remote Desktop from the internet.");
            Events(rdp, "Security", "4624", (c, r) => c[4] == "10" && IsPublicIp(c[3]) ? 3 : -1);
            Events(rdp, "TerminalServices-LocalSessionManager", "21,25", (c, r) => IsPublicIp(c[3]) ? 3 : -1);
            Events(rdp, "TerminalServices-RemoteConnectionManager", "1149", (c, r) => { Match m = Param3.Match(c[2]); return m.Success && IsPublicIp(m.Groups[1].Value) ? 2 : -1; });

            var logons = new List<Tuple<DateTime, bool, string, Row>>();
            Func<string[], Row, int> collect = (c, r) => {
                int t = r.TimeColumn(); DateTime d; IPAddress a;
                if (t >= 0 && Row.TryTime(r.Cells[t], out d) && IPAddress.TryParse(c[3], out a) && !IPAddress.IsLoopback(a)) logons.Add(Tuple.Create(d, c[1] == "4624", c[3], r));
                return -1;
            };
            Rule guess = Events(add("password-guessed", Severity.High, "Many failed logons, then a success", "At least 10 failed logons from one address were followed within 60 minutes by a successful logon from the same address.", "Check whether the successful account is one of those that failed."), "Security", "4624,4625", collect);
            Rule fail = Events(add("password-attack", Severity.Medium, "Many failed logons from one address", "One address caused at least 20 failed logons and no matching success was found.", "A saved old password or a broken service can also cause this."), "Security", "4624,4625", (c, r) => -1);
            var guessed = new HashSet<string>();
            guess.Finish = () => {
                var hits = new List<KeyValuePair<Row, int>>();
                foreach (var g in logons.GroupBy(x => x.Item3))
                {
                    var f = g.Where(x => !x.Item2).OrderBy(x => x.Item1).ToList();
                    if (f.Count < 10) continue;
                    foreach (var ok in g.Where(x => x.Item2).OrderBy(x => x.Item1))
                    {
                        var near = f.Where(x => x.Item1 <= ok.Item1 && x.Item1 >= ok.Item1.AddMinutes(-60)).ToList();
                        if (near.Count < 10) continue;
                        guessed.Add(g.Key);
                        hits.Add(Hit(ok.Item4)); hits.AddRange(near.Select(x => Hit(x.Item4)));
                        break;
                    }
                }
                return hits;
            };
            fail.Finish = () => logons.Where(x => !x.Item2 && !guessed.Contains(x.Item3)).GroupBy(x => x.Item3).Where(g => g.Count() >= 20).SelectMany(g => g.OrderBy(x => x.Item1).Select(x => Hit(x.Item4))).ToList();

            Events(add("account-created", Severity.Medium, "User account was created", "A new local or domain account was created (event 4720).", "Check who created it and whether it was expected."), "Security", "4720");
            Events(add("group-added", Severity.Medium, "Account was added to a local group", "Event 4732. The User column shows the group. Administrators and Remote Desktop Users matter most.", "Installing software can also add group members."), "Security", "4732");
            add("remote-tool", Severity.Medium, "Incoming remote-control session", "AnyDesk, TeamViewer or a similar tool recorded an incoming connection.", "Confirm with the user or IT whether this was support work. Times are as written by the tool and may be local.")
                .On("RemoteAccess", "Direction,RemoteIdOrIP", (c, r) => c[0] == "Incoming" ? 1 : -1);

            Rule fake = add("fake-system", Severity.High, "Windows process name in the wrong folder", "A program is named like a Windows system process, such as svchost.exe, but is not in the Windows folders.", "Check the signature and hash. Files inside Windows setup folders can appear here.");
            foreach (string s in "Processes:Path|BAM_DAM:Path|Prefetch:ExecutablePath|Amcache:Path|PCA:Path".Split('|')) fake.On(s.Split(':')[0], s.Split(':')[1], (c, r) => SysName.IsMatch(c[0]) && !SysHome.IsMatch(c[0]) ? 0 : -1);
            Names(add("double-extension", Severity.High, "Program disguised as a document", "The name ends like report.pdf.exe. Windows hides the last part by default, so the user sees only report.pdf.", "Check where the file came from."), DoubleExt);
            Names(add("flipped-name", Severity.High, "File name uses a hidden direction character", "The name contains U+202E or U+202D, which reverses how it looks, for example to make an .exe look like a .jpg.", "The app shows the character as [U+202E]. Check the real extension."), Flip);

            var renamed = new Dictionary<string, List<Row>>(StringComparer.OrdinalIgnoreCase);
            Rule ransom = add("mass-rename", Severity.High, "Many documents renamed with a new extension", "At least 100 files were renamed by adding the same unusual extension, such as report.docx.locked. Ransomware does this while encrypting.", "Look for a ransom note, and for the program that was running at that time.")
                .On("UsnJrnl", "FileName,Reasons", (c, r) => {
                    if (c[1].IndexOf("RenameNewName", StringComparison.OrdinalIgnoreCase) < 0) return -1;
                    Match m = Locked.Match(c[0]); string e = m.Groups[2].Value;
                    if (!m.Success || NormalExt.Contains(e)) return -1;
                    List<Row> l; if (!renamed.TryGetValue(e, out l)) renamed[e] = l = new List<Row>();
                    l.Add(r); return -1;
                });
            ransom.Finish = () => renamed.Values.Where(l => l.Count >= 100).SelectMany(l => l.Select(r => new KeyValuePair<Row, int>(r, Array.IndexOf(r.Header, "FileName")))).ToList();

            Rule ran = add("ran-drop", Severity.Low, "Programs ran from Temp, Downloads or Public", "Windows recorded these programs running from folders where malware is often saved. Installers do the same, so expect harmless entries.", "Look for unknown names and check them with Find everywhere.");
            foreach (string s in "Prefetch:ExecutablePath|BAM_DAM:Path|PCA:Path|UserAssist:Program|WindowsTimeline:Application|StartupInfo:Program|Processes:Path".Split('|')) ran.On(s.Split(':')[0], s.Split(':')[1], Drop);
            add("mail-homepage", Severity.High, "Outlook folder opens a web page", "An Outlook folder has a home page address set. Current versions of Outlook ignore it unless it was turned back on, and attackers have used it to run code when Outlook starts.", "Check the address and the time the key was last written. Some older company add-ins used this too.")
                .On("Outlook", "Type,Path", (c, r) => c[0] == "Folder home page" ? 1 : -1);
            add("risky-attachment", Severity.Medium, "Risky type of email attachment was opened", "Outlook saved a copy of an attachment that can run code or hide other files, such as a script, disk image, shortcut or macro document. This happens when an attachment is opened or previewed.", "Find the email it came with, and check what ran in the next few minutes.")
                .On("Outlook", "Type,Name", (c, r) => c[0] == "Opened attachment" && RiskyMail.IsMatch(c[1]) ? 1 : -1);
            add("removable-files", Severity.Low, "Files opened from a removable drive", "Shortcut files show that these were opened from a USB or similar drive. This does not prove that anything was copied.", "Compare the times with USB Devices and MountPoints.")
                .On("LNKFiles", "DriveType,TargetPath", (c, r) => c[0] == "Removable" ? 1 : -1);
            add("timestomp", Severity.Low, "File times may have been altered", "A program file in a user folder has a creation time earlier than its file system record, and that time has no fraction of a second. Copying and unpacking can also cause this.", "Compare with the USN journal and Prefetch before drawing a conclusion.")
                .On("MFT", "FullPath,TimestompHint", (c, r) => c[1].Contains("SI_Created<FN_Created") && c[1].Contains("no sub-seconds") && Regex.IsMatch(c[0], @"\.(exe|dll|sys|ps1|bat|scr)$", RegexOptions.IgnoreCase) && UserPath.IsMatch(c[0]) ? 1 : -1);
            add("audit-gap", Severity.Low, "Some security events were not being recorded", "The audit policy was off for logons, new processes or account changes. If those events are missing, that does not mean nothing happened.", "Mention this limit in the report. New-process auditing is off by default in Windows.")
                .On("AuditPolicy", "Subcategory,Note", (c, r) => c[1].Contains("NOT being recorded") && (c[0] == "Logon" || c[0] == "Process Creation" || c[0] == "User Account Management") ? 1 : -1);
            foreach (string m in Map.Split(' ')) { string[] p = m.Split(':'); all.First(r => r.Id == p[0]).Techniques = p[1].Split(','); }
            return all;
        }

        const string Map = "log-cleared:T1685.005 anti-recovery:T1490 service-user-folder:T1543.003 service-install:T1543.003,T1569.002 signature-broken:T1554 service-unsigned:T1543.003 ifeo-access:T1546.008 ifeo:T1546.012 winlogon:T1547.004 autorun-drop:T1547.001,T1053.005 wmi:T1546.003 "
            + "ps-encoded:T1059.001,T1027.010 ps-download-run:T1059.001,T1105 lolbin:T1218,T1105 defender-off:T1685 defender-exclusion:T1685 rdp-public:T1021.001,T1133 password-guessed:T1110,T1078 password-attack:T1110 account-created:T1136 group-added:T1098.007 remote-tool:T1219 fake-system:T1036.005 "
            + "double-extension:T1036.007 flipped-name:T1036.002 mass-rename:T1486 ran-drop:T1204.002 mail-homepage:T1137.004 risky-attachment:T1566.001,T1204.002 timestomp:T1070.006";

        static KeyValuePair<Row, int> Hit(Row r) { return new KeyValuePair<Row, int>(r, Math.Max(0, Array.IndexOf(r.Header, "Details"))); }

        public static LeadScan Run(IDictionary<string, string> files, Func<string, string> label, CancellationToken stop)
        {
            var scan = new LeadScan();
            List<Rule> rules = Create();
            var leads = rules.ToDictionary(r => r, r => new Lead { Rule = r });
            var keys = rules.ToDictionary(r => r, r => new StringBuilder());
            var broken = new HashSet<Rule>(); var usable = new HashSet<Rule>();
            Action<Rule, Row, int> hit = (rule, r, col) => {
                Lead l = leads[rule]; l.Total++;
                keys[rule].Append(Path.GetFileName(r.File)).Append('#').Append(r.Number).Append('\n');
                if (l.Rows.Count >= Lead.MaxRows) return;
                int t = r.TimeColumn();
                l.Rows.Add(new Row { File = r.File, Artifact = r.Artifact, Number = r.Number, Header = r.Header, Cells = r.Cells, View = new[] { r.Artifact, t < 0 ? "" : r.Cells[t], r.Header[col], r.Cells[col], r.Number.ToString(CultureInfo.InvariantCulture) } });
            };
            foreach (string art in rules.SelectMany(r => r.Sources).Select(s => s.Artifact).Distinct().ToList())
            {
                string path; if (!files.TryGetValue(art, out path)) continue;
                var use = rules.SelectMany(r => r.Sources.Where(s => s.Artifact == art).Select(s => new { Rule = r, Source = s, Pick = new int[s.Columns.Length], Cells = new string[s.Columns.Length] })).ToList();
                bool first = true; int total = 0; var bad = new HashSet<Source>();
                try
                {
                    Csv.Scan(path, label(path), "", stop, ref total, (row, m) => {
                        if (first)
                        {
                            first = false;
                            foreach (var u in use.ToList())
                            {
                                for (int i = 0; i < u.Pick.Length; i++) u.Pick[i] = Array.IndexOf(row.Header, u.Source.Columns[i]);
                                if (u.Pick.All(i => i >= 0)) continue;
                                use.Remove(u); bad.Add(u.Source); broken.Add(u.Rule);
                                scan.Problems.Add(u.Rule.Name + ": " + label(path) + " does not have the expected columns");
                            }
                        }
                        for (int k = 0; k < use.Count; k++)
                        {
                            var u = use[k];
                            for (int i = 0; i < u.Pick.Length; i++) u.Cells[i] = row.Cells[u.Pick[i]];
                            int c;
                            try { c = u.Source.Match(u.Cells, row); }
                            catch (RegexMatchTimeoutException) { broken.Add(u.Rule); scan.Problems.Add(u.Rule.Name + ": " + label(path) + " row " + row.Number + " took too long to check"); continue; }
                            if (c >= 0) hit(u.Rule, row, u.Pick[c]);
                        }
                    });
                    foreach (Rule r in rules) if (r.Sources.Any(s => s.Artifact == art && !bad.Contains(s))) usable.Add(r);
                }
                catch (IOException ex) { Failed(scan, broken, use.Select(u => u.Rule), label(path), ex); }
                catch (UnauthorizedAccessException ex) { Failed(scan, broken, use.Select(u => u.Rule), label(path), ex); }
            }
            foreach (Rule r in rules)
            {
                if (r.Finish != null) foreach (var h in r.Finish()) hit(r, h.Key, h.Value);
                var have = r.Sources.Select(s => s.Artifact).Distinct().Where(files.ContainsKey).ToList();
                if (have.Count == 0) scan.NotChecked.Add(r.Name + " (needs " + string.Join(" or ", r.Sources.Select(s => s.Artifact).Distinct().Take(4)) + ")");
                else if (!usable.Contains(r) && leads[r].Total == 0) scan.NotChecked.Add(r.Name + " (" + string.Join(", ", have) + " could not be used, see problems)");
                else scan.Checked.Add(r.Name + (broken.Contains(r) ? " (only partly, see problems)" : "") + " - " + string.Join(", ", have));
                Lead l = leads[r];
                if (l.Total == 0) continue;
                l.Key = Integrity.Hex(Encoding.UTF8.GetBytes(r.Id + "\n" + keys[r])).Substring(0, 32);
                scan.Leads.Add(l);
            }
            FromRun(scan, files, label, stop, "Sigma", "RuleId"); FromRun(scan, files, label, stop, "YARA", "Rule");
            scan.Leads = scan.Leads.OrderBy(l => l.Rule.Level).ToList();
            return scan;
        }

        static void FromRun(LeadScan scan, IDictionary<string, string> files, Func<string, string> label, CancellationToken stop, string art, string idColumn)
        {
            string path, name = art + " rules"; if (!files.TryGetValue(art, out path)) { scan.NotChecked.Add(name + " (not run, see the Detection page)"); return; }
            bool sigma = art == "Sigma"; var by = new Dictionary<string, Lead>(StringComparer.Ordinal); var keys = new Dictionary<Lead, List<string>>(); int[] c = null; int total = 0;
            try
            {
                Csv.Scan(path, label(path), "", stop, ref total, (r, m) => {
                    if (c == null)
                    {
                        c = (sigma ? "RuleId,Rule,Level,Description,FalsePositives,Attack,TimeUTC,Details,Log,RecordId,Computer" : "Rule,Rule,RuleFile,Description,File,SHA256,File").Split(',').Select(x => Array.IndexOf(r.Header, x)).ToArray();
                        if (c.Any(i => i < 0)) throw new InvalidDataException("the columns are not the expected ones");
                    }
                    string id = r.Cells[c[0]] + (sigma ? "" : "|" + r.Cells[c[2]]); Lead l;
                    if (!by.TryGetValue(id, out l))
                    {
                        string lv = sigma ? r.Cells[c[2]] : "", why = r.Cells[c[3]], fp = sigma ? r.Cells[c[4]] : "";
                        by[id] = l = new Lead { Rule = new Rule { Id = art.ToLowerInvariant() + ":" + id, Name = r.Cells[c[1]], Level = lv == "critical" || lv == "high" ? Severity.High : lv == "medium" || !sigma ? Severity.Medium : Severity.Low,
                            Why = art + " rule. " + (why == "" ? "The rule has no description." : why), Next = sigma ? (fp == "" || fp.Equals("Unknown", StringComparison.OrdinalIgnoreCase) ? "The rule lists no known harmless causes. Check what happened just before and after." : "Known harmless causes, from the rule's author: " + fp) : "Check the matched text and the file's hash. YARA rules can also match harmless files.",
                            Techniques = sigma ? System.Text.RegularExpressions.Regex.Matches(r.Cells[c[5]], @"(?:^|; )(T\d{4}(?:\.\d{3})?)\b").Cast<Match>().Select(x => x.Groups[1].Value).ToArray() : new string[0] } };
                        keys[l] = new List<string>();
                    }
                    l.Total++; keys[l].Add(string.Join("|", (sigma ? c.Skip(6) : c.Skip(5)).Select(i => r.Cells[i])));
                    if (l.Rows.Count >= Lead.MaxRows) return;
                    int show = sigma ? c[7] : c[4];
                    l.Rows.Add(new Row { File = r.File, Artifact = r.Artifact, Number = r.Number, Header = r.Header, Cells = r.Cells, View = new[] { r.Artifact, sigma ? r.Cells[c[6]] : "", r.Header[show], r.Cells[show], r.Number.ToString(CultureInfo.InvariantCulture) } });
                });
            }
            catch (IOException ex) { scan.Problems.Add(name + " could not be read completely: " + ex.Message); }
            catch (UnauthorizedAccessException ex) { scan.Problems.Add(name + " could not be read completely: " + ex.Message); }
            catch (InvalidDataException ex) { scan.Problems.Add(name + " could not be read: " + ex.Message); }
            foreach (var k in keys) { k.Value.Sort(StringComparer.Ordinal); k.Key.Key = Integrity.Hex(Encoding.UTF8.GetBytes(k.Key.Rule.Id + "\n" + string.Join("\n", k.Value))).Substring(0, 32); scan.Leads.Add(k.Key); }
            string info = Path.Combine(Path.GetDirectoryName(path), sigma ? Detect.SigmaInfo : Detect.YaraInfo), run = null;
            try { run = Detect.Saved(info); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            scan.Checked.Add(name + " - " + (run ?? "details of the run are missing") + (run != null && sigma && File.ReadLines(info).Take(12).Any(x => x.StartsWith("LIMITED", StringComparison.Ordinal)) ? " Limited check: only the event table was available." : ""));
        }

        static void Failed(LeadScan s, HashSet<Rule> broken, IEnumerable<Rule> rules, string label, Exception ex)
        {
            foreach (Rule r in rules) broken.Add(r);
            s.Problems.Add(label + " could not be read completely: " + ex.Message);
        }
    }

    public class AnalystFile
    {
        readonly string path; readonly string[] head;
        public readonly List<string[]> Rows = new List<string[]>();
        public string Error;

        public AnalystFile(string folder, string name, params string[] columns)
        {
            path = Path.Combine(folder, name); head = columns;
            if (!File.Exists(path)) return;
            try
            {
                int n = 0;
                string[] h = Csv.Scan(path, "", "", CancellationToken.None, ref n, (r, m) => Rows.Add(r.Cells));
                if (!h.SequenceEqual(head)) throw new InvalidDataException("unexpected columns");
            }
            catch (Exception ex) { Rows.Clear(); Error = name + " could not be read, so it is locked to protect it: " + ex.Message; }
        }

        public void Save()
        {
            if (Error != null) throw new IOException(Error);
            string tmp = path + ".tmp";
            File.WriteAllLines(tmp, new[] { Csv.Line(head) }.Concat(Rows.Select(r => Csv.Line(r))), new UTF8Encoding(true));
            File.Copy(tmp, path, true); File.Delete(tmp);
        }
    }

    public class LeadStore
    {
        public const string FileName = "analyst_leads.csv";
        readonly AnalystFile file;
        public string Error { get { return file.Error; } }

        public LeadStore(string folder) { file = new AnalystFile(folder, FileName, "RuleId", "Rule", "Decision", "Reason", "DecidedBy", "DecidedUTC", "MatchingRows", "RulesVersion", "EvidenceKey"); }

        public List<string> Apply(IEnumerable<Lead> leads)
        {
            var changed = new List<string>();
            foreach (Lead l in leads)
            {
                string[] r = file.Rows.FirstOrDefault(x => x[0] == l.Rule.Id);
                if (r == null) continue;
                if (r[8] != l.Key) { if (r[2] != "") changed.Add(l.Rule.Name); continue; }
                l.Decision = r[2]; l.Reason = r[3]; l.DecidedBy = r[4]; l.DecidedUtc = r[5];
            }
            return changed;
        }

        public void Set(Lead l, string decision, string reason)
        {
            string by = Environment.UserDomainName + "\\" + Environment.UserName, at = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);
            int i = file.Rows.FindIndex(x => x[0] == l.Rule.Id);
            string[] old = i < 0 ? null : file.Rows[i], row = { l.Rule.Id, l.Rule.Name, decision, reason, by, at, l.Total.ToString(CultureInfo.InvariantCulture), RuleSet.Version, l.Key };
            if (i < 0) file.Rows.Add(row); else file.Rows[i] = row;
            try { file.Save(); } catch { if (i < 0) file.Rows.Remove(row); else file.Rows[i] = old; throw; }
            l.Decision = decision; l.Reason = reason; l.DecidedBy = by; l.DecidedUtc = at;
        }
    }

    public class HashCheck { public int Same; public List<string> Changed = new List<string>(), Missing = new List<string>(), Unlisted = new List<string>(); public string Source = ""; public Dictionary<string, string> Files = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); }

    public static class Integrity
    {
        public static string Hex(byte[] b) { using (SHA256 a = SHA256.Create()) return BitConverter.ToString(a.ComputeHash(b)).Replace("-", ""); }
        public static string HashFile(string p) { using (var s = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) using (SHA256 a = SHA256.Create()) return BitConverter.ToString(a.ComputeHash(s)).Replace("-", ""); }

        public static HashCheck Verify(string folder, CancellationToken stop)
        {
            folder = folder.TrimEnd('\\');
            var r = new HashCheck(); var want = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            string list = Path.Combine(folder, "run_hashes_sha256.txt");
            if (File.Exists(list))
            {
                r.Source = "run_hashes_sha256.txt";
                foreach (string l in File.ReadAllLines(list)) if (l.Length > 66) want[l.Substring(66)] = l.Substring(0, 64);
            }
            else foreach (string h in Directory.GetFiles(folder, "hashes_sha256.csv", SearchOption.AllDirectories))
            {
                r.Source = "hashes_sha256.csv"; int n = 0;
                Csv.Scan(h, "", "", stop, ref n, (row, m) => { if (row.Cells.Length >= 2) want[(Path.GetDirectoryName(h) + "\\" + row.Cells[0]).Substring(folder.Length + 1)] = row.Cells[1]; });
            }
            foreach (var w in want)
            {
                stop.ThrowIfCancellationRequested();
                string p = Path.Combine(folder, w.Key);
                if (!File.Exists(p)) { r.Missing.Add(w.Key); continue; }
                string now = HashFile(p); r.Files[w.Key] = now;
                if (now.Equals(w.Value, StringComparison.OrdinalIgnoreCase)) r.Same++; else r.Changed.Add(w.Key);
            }
            foreach (string p in Directory.GetFiles(folder, "*.csv", SearchOption.AllDirectories))
            {
                string rel = p.Substring(folder.Length + 1);
                if (!want.ContainsKey(rel) && !Path.GetFileName(p).StartsWith("analyst_", StringComparison.OrdinalIgnoreCase) && Path.GetFileName(p) != "hashes_sha256.csv") { r.Unlisted.Add(rel); r.Files[rel] = HashFile(p); }
            }
            return r;
        }
    }
}
