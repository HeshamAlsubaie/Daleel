using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32;

namespace DaleelGui
{
    public class ModuleInfo
    {
        public string Key, Label, Desc, Group;
        public bool Live, Image;
    }

    public class Playbook
    {
        public string Name { get; set; }
        public string Hint { get; set; }
        public string[] Modules;
    }

    public static class Catalog
    {
        public static readonly string[] Volatile = { "Network", "DnsCache", "ArpCache", "Processes" };
        public static readonly string[] Heavy = { "MFT", "UsnJrnl" };

        static readonly string[][] GroupDefs = {
            new[] { "Volatile (live only)", "Processes", "Network", "DnsCache", "ArpCache" },
            new[] { "What was executed?", "Prefetch", "ShimCache", "Amcache", "BAM_DAM", "UserAssist", "PCA", "SRUM", "RADAR" },
            new[] { "What was opened?", "LNKFiles", "RecentFiles", "JumpLists", "ShellBags", "UserMRU", "WindowsTimeline", "NotepadTabs", "Thumbcache" },
            new[] { "What was plugged in?", "USBDevices", "SetupAPI", "MountPoints" },
            new[] { "How does it persist?", "Autoruns", "StartupInfo", "Services", "ScheduledTasks" },
            new[] { "Who logged in or connected?", "Users", "SAM", "EventLogs", "RDPClient", "RemoteAccess", "NetworkProfiles", "NetInterfaces" },
            new[] { "What changed on disk?", "MFT", "UsnJrnl", "RecycleBin" },
            new[] { "Mail and chat", "Outlook", "Teams" },
            new[] { "Web, shell and system", "BrowserHistory", "PSHistory", "DefenderLogs", "SystemInfo", "InstalledSoftware" }
        };

        public static IEnumerable<string> Groups { get { return GroupDefs.Select(g => g[0]).Concat(new[] { "Other" }); } }

        public static readonly Playbook[] Playbooks = {
            new Playbook { Name = "Quick triage", Hint = "First look at any machine", Modules = new[] { "Processes", "Network", "SystemInfo", "Users", "Prefetch", "Autoruns", "EventLogs" } },
            new Playbook { Name = "Ransomware", Hint = "Execution, tampering, file changes", Modules = new[] { "Processes", "Network", "SystemInfo", "Prefetch", "Amcache", "Services", "ScheduledTasks", "DefenderLogs", "EventLogs", "MFT", "UsnJrnl" } },
            new Playbook { Name = "USB / data theft", Hint = "Devices and files touched", Modules = new[] { "SystemInfo", "USBDevices", "SetupAPI", "MountPoints", "ShellBags", "LNKFiles", "JumpLists", "RecentFiles", "WindowsTimeline" } },
            new Playbook { Name = "Remote access", Hint = "RDP, AnyDesk, TeamViewer", Modules = new[] { "Processes", "Network", "SystemInfo", "RDPClient", "RemoteAccess", "SAM", "SRUM", "EventLogs" } },
            new Playbook { Name = "Persistence hunt", Hint = "What survives a reboot", Modules = new[] { "SystemInfo", "Autoruns", "StartupInfo", "Services", "ScheduledTasks", "EventLogs" } },
            new Playbook { Name = "Everything", Hint = "All modules, slowest", Modules = null }
        };

        public static List<ModuleInfo> Parse(string script)
        {
            var list = new List<ModuleInfo>();
            foreach (Match m in Regex.Matches(script, @"^    (\w+)\s*=\s*@\{ Fn = 'Get-K\w+'.*$", RegexOptions.Multiline))
            {
                string line = m.Value, key = m.Groups[1].Value;
                if (line.Contains("Hidden = $true")) continue;
                Match modes = Regex.Match(line, @"Modes = ('\w+'(?:,'\w+')*)");
                Match desc = Regex.Match(line, @"Desc = '((?:[^']|'')*)'");
                Match label = Regex.Match(line, @"Label = '([^']*)'");
                string[] g = GroupDefs.FirstOrDefault(x => x.Skip(1).Contains(key));
                list.Add(new ModuleInfo {
                    Key = key, Label = label.Success ? label.Groups[1].Value : key, Desc = desc.Groups[1].Value.Replace("''", "'"),
                    Live = modes.Value.Contains("'Live'"), Image = modes.Value.Contains("'Image'"), Group = g == null ? "Other" : g[0]
                });
            }
            return list;
        }
    }

    public enum SourceMode { Live, Image, File }

    public class CollectOptions
    {
        public SourceMode Mode;
        public List<string> Paths = new List<string>();
        public List<string> Modules = new List<string>();
        public int Days = -1;
        public int MaxEvents = 5000;
        public bool AllEvents, Hash = true, RawCopies, VerifyImage;
        public string ImageRoot;
        public bool Ad1 { get { return Paths.Count == 1 && Preflight.Ext(Paths[0]) == ".ad1"; } }
        public bool Direct { get { return Mode == SourceMode.Image && Paths.Count > 0 && Disk.Supported(Paths[0]) || Mode == SourceMode.File && Ad1; } }
        public string OutputRoot = "";
        public bool TempOnOutput;
        public string KitRecord = "";
    }

    public class Stage
    {
        public string Name, Folder;
        public List<string> Modules = new List<string>();
        public bool Minimal, Raw;
    }

    public static class CommandBuilder
    {
        public static string Quote(string s)
        {
            var sb = new StringBuilder("'");
            foreach (char c in s) { if (c == '"') continue; sb.Append(c); if (c == '\'' || (c >= '\u2018' && c <= '\u201B')) sb.Append(c); }
            return sb.Append('\'').ToString();
        }

        public static List<Stage> Plan(CollectOptions o)
        {
            var r = new List<Stage>();
            if (o.Mode == SourceMode.File && o.Direct) r.Add(new Stage { Name = "Files from the image", Folder = RawCopier.Folder, Raw = true });
            if (o.Mode == SourceMode.File) { r.Add(new Stage { Name = "Exported files", Folder = "1_Files" }); return r; }
            var vol = Catalog.Volatile.Where(m => o.Mode == SourceMode.Live && o.Modules.Contains(m)).ToList();
            var heavy = Catalog.Heavy.Where(m => o.Modules.Contains(m)).ToList();
            var rest = o.Modules.Where(m => !Catalog.Volatile.Contains(m) && !Catalog.Heavy.Contains(m)).Distinct().ToList();
            if (vol.Count > 0) r.Add(new Stage { Name = "Volatile data", Folder = "1_Volatile", Modules = vol, Minimal = true });
            if (o.Direct && rest.Count + heavy.Count > 0) r.Add(new Stage { Name = "Files from the image", Folder = RawCopier.Folder, Raw = true });
            if (o.Mode == SourceMode.Live && o.RawCopies && rest.Count + heavy.Count > 0) r.Add(new Stage { Name = "Raw file copies", Folder = RawCopier.Folder, Raw = true });
            if (rest.Count > 0) r.Add(new Stage { Name = "Artifacts", Folder = "2_Artifacts", Modules = rest });
            if (heavy.Count > 0) r.Add(new Stage { Name = "File system", Folder = "3_FileSystem", Modules = heavy, Minimal = true });
            return r;
        }

        public static string Build(string script, CollectOptions o, Stage s, string outDir)
        {
            if (s.Raw && o.Direct) return "# Daleel GUI reads " + Quote(o.Paths[0]) + " (read-only) and copies the files needed to " + Quote(outDir);
            if (s.Raw) return "# Daleel GUI copies the original files to " + Quote(outDir);
            var c = new StringBuilder("& " + Quote(script) + " -Mode " + o.Mode);
            string copied = o.Direct ? o.ImageRoot ?? Path.Combine(Path.GetDirectoryName(outDir), RawCopier.Folder) : null;
            if (o.Mode == SourceMode.Image) c.Append(" -ImagePath " + Quote(copied ?? o.Paths.FirstOrDefault() ?? ""));
            if (o.Mode == SourceMode.File) c.Append(" -FilePath " + (copied != null ? Quote(copied) : string.Join(",", o.Paths.Select(Quote))));
            else c.Append(" -Modules " + string.Join(",", s.Modules));
            if (s.Minimal) c.Append(" -MinimalHives");
            if (o.Mode != SourceMode.File && o.Days >= 0 && s.Modules.Contains("EventLogs")) c.Append(" -Days " + o.Days);
            if (o.Mode == SourceMode.File && o.AllEvents) c.Append(" -AllEvents");
            if (o.MaxEvents != 5000 && (o.Mode == SourceMode.File || s.Modules.Contains("EventLogs"))) c.Append(" -MaxEvents " + o.MaxEvents);
            if (!o.Hash) c.Append(" -NoHash");
            return c.Append(" -Action Csv -OutputPath " + Quote(outDir)).ToString();
        }
    }

    public enum CheckLevel { Ok, Warn, Block }

    public class Check
    {
        public CheckLevel Level;
        public string Text;
        public Check(CheckLevel l, string t) { Level = l; Text = t; }
    }

    public static class Preflight
    {
        static readonly string[] NeedMount = { ".ex01", ".l01", ".vmdk", ".vdi", ".qcow2", ".aff", ".aff4" };
        public static readonly string[] Virtual = { ".vhd", ".vhdx", ".iso" };

        public static string Ext(string p) { int i = p.LastIndexOf('.'); return i < 0 || p.IndexOfAny(new[] { '\\', '/' }, i) >= 0 ? "" : p.Substring(i).ToLowerInvariant(); }

        static string Norm(string p)
        {
            p = p.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
            return (p.Length == 1 && char.IsLetter(p[0]) ? p + ":" : p).ToLowerInvariant() + "\\";
        }

        public static bool SmallFiles(string format) { return format != null && format.StartsWith("FAT", StringComparison.OrdinalIgnoreCase); }

        public static bool IsInside(string child, string parent) { return Norm(child).StartsWith(Norm(parent), StringComparison.Ordinal); }

        public static List<Check> Run(CollectOptions o, bool admin, string systemDrive)
        {
            var r = new List<Check>();
            Action<CheckLevel, string> add = (l, t) => r.Add(new Check(l, t));

            if (admin) add(CheckLevel.Ok, "Running as Administrator");
            else if (o.Mode == SourceMode.Image) add(CheckLevel.Block, "Images need Administrator. Close Daleel and choose Run as administrator.");
            else add(CheckLevel.Warn, "Not Administrator: many artifacts will be missing.");

            if (o.Mode != SourceMode.Live)
            {
                if (o.Paths.Count == 0) add(CheckLevel.Block, "Choose the evidence path.");
                foreach (string p in o.Paths)
                {
                    string x = Ext(p);
                    if (NeedMount.Contains(x)) add(CheckLevel.Block, Words.F("{0} must be mounted first. Use Arsenal Image Mounter or FTK Imager (read-only), then enter its drive letter.", x.ToUpperInvariant()));
                    else if (Regex.IsMatch(x, "^(\\.e(0[2-9]|[1-9][0-9])|\\.ad([2-9]|[1-9][0-9]+)|\\.00[2-9]|\\.0[1-9][0-9])$")) add(CheckLevel.Block, "This is a later part of a split image. Choose its first part (.E01, .AD1 or .001).");
                    else if (o.Mode == SourceMode.File && (Virtual.Contains(x) || x == ".e01")) add(CheckLevel.Block, "This is a disk image. Switch to Image or triage folder.");
                    else if (o.Mode == SourceMode.File && x == ".ad1" && !o.Ad1) add(CheckLevel.Block, "Choose one .AD1 image at a time, without other files.");
                    else if (!File.Exists(p) && !Directory.Exists(p)) add(CheckLevel.Block, Words.F("Not found: {0}", p));
                    else if (o.Mode == SourceMode.Image && File.Exists(p) && !Virtual.Contains(x) && !Disk.Supported(p)) add(CheckLevel.Block, "This is a single file. Switch to Exported files.");
                    else add(CheckLevel.Ok, Words.F("Source found: {0}", p));
                    if (Directory.Exists(p) && o.OutputRoot != "" && IsInside(o.OutputRoot, p))
                        add(CheckLevel.Block, "The output folder is inside the evidence. Choose another folder.");
                }
            }
            if (o.Direct && File.Exists(o.Paths[0]))
            {
                add(CheckLevel.Ok, "The image is read directly, without mounting it. The files needed are copied to the output folder first.");
                if (o.Ad1) add(CheckLevel.Warn, "An AD1 image holds only the files chosen when it was made. An artifact with no data may simply not be in it.");
                if (o.Mode == SourceMode.Image) if (o.Modules.Any(m => m == "Services" || m == "Autoruns" || m == "ScheduledTasks")) add(CheckLevel.Warn, "Programs used by services, startup entries and tasks are copied too, so signatures and hashes can be checked. They may be malware: do not open them. Antivirus on this computer may remove some.");
                if (o.VerifyImage) add(CheckLevel.Ok, "The whole image will be read to check its hash. This can take hours for a large image.");
            }
            if (o.Mode != SourceMode.File && o.Modules.Count == 0) add(CheckLevel.Block, "Choose at least one module.");

            if (o.OutputRoot == "" || !Path.IsPathRooted(o.OutputRoot)) add(CheckLevel.Block, "Choose a full path for the output folder.");
            else
            {
                if (o.Mode == SourceMode.Live && systemDrive != "" && IsInside(o.OutputRoot, systemDrive))
                    add(CheckLevel.Warn, "Output is on the machine being examined. An external drive avoids overwriting deleted data.");
                try
                {
                    long gb = new DriveInfo(Path.GetPathRoot(o.OutputRoot)).AvailableFreeSpace >> 30;
                    if (o.TempOnOutput) add(CheckLevel.Ok, "Temporary files also go to the output drive, not to this computer's disk.");
                    if (SmallFiles(new DriveInfo(Path.GetPathRoot(o.OutputRoot)).DriveFormat) && (o.Direct || o.RawCopies && o.Mode == SourceMode.Live)) add(CheckLevel.Warn, "The output drive uses FAT32, which cannot hold files of 4 GB or more. Large event logs, $MFT or $UsnJrnl may fail. Use a drive formatted as NTFS or exFAT.");
                    add(gb < 5 ? CheckLevel.Warn : CheckLevel.Ok, Words.F("{0} GB free for output", gb.ToString(CultureInfo.InvariantCulture)));
                }
                catch { add(CheckLevel.Warn, "Free space could not be checked for this output folder."); }
            }
            if (o.RawCopies && o.Mode == SourceMode.Live)
            {
                if (!admin) add(CheckLevel.Block, "Raw copies need Administrator. Restart Daleel as administrator, or turn them off.");
                else add(CheckLevel.Ok, "Raw copies are on. They can need several GB and make the run longer.");
            }
            if (Cleanup.LoadedHives().Count > 0)
                add(CheckLevel.Block, "Daleel registry hives are already loaded. Close any other Daleel window, or select Clean leftovers if none is open.");
            return r;
        }
    }

    public enum LineKind { Info, Ok, Warn, Error, Head }

    public class EngineLine
    {
        public LineKind Kind;
        public string Text, Started, Finished;
        public int Rows = -1;

        static readonly Regex Ansi = new Regex("\x1B\\[[0-9;]*[A-Za-z]");
        static readonly Regex Start = new Regex(@"^\[\*\] (\w+) \.\.\.$");
        static readonly Regex Done = new Regex(@"^\[\+\] (\w+) : (\d+) rows \(");
        static readonly Regex Empty = new Regex(@"^\[[!\-]\] (\w+) : no data");

        public static EngineLine Parse(string s)
        {
            s = Ansi.Replace(s, "").Trim('\uFEFF', '\r');
            var l = new EngineLine { Text = s, Kind = LineKind.Info };
            if (s.StartsWith("[+]", StringComparison.Ordinal)) l.Kind = LineKind.Ok;
            else if (s.StartsWith("[!]", StringComparison.Ordinal)) l.Kind = LineKind.Warn;
            else if (s.StartsWith("[-]", StringComparison.Ordinal)) l.Kind = LineKind.Error;
            else if (s.StartsWith("[#]", StringComparison.Ordinal)) l.Kind = LineKind.Head;
            Match m = Start.Match(s);
            if (m.Success) l.Started = m.Groups[1].Value;
            else if ((m = Done.Match(s)).Success) { l.Finished = m.Groups[1].Value; l.Rows = int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture); }
            else if ((m = Empty.Match(s)).Success) l.Finished = m.Groups[1].Value;
            return l;
        }

        public static string LimitWarning(string s, int max)
        {
            Match m = Regex.Match(s, @"^\[\*\]\s+(.+?) : (\d+) events$");
            if (!m.Success || int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) < max) return null;
            return m.Groups[1].Value + " may have hit the " + max + "-event limit, so older events may be missing. Raise the limit or shorten the period.";
        }
    }

    public static class Cleanup
    {
        public static List<string> LoadedHives()
        {
            try { return Registry.LocalMachine.GetSubKeyNames().Where(n => n.StartsWith("DALEEL_", StringComparison.OrdinalIgnoreCase)).ToList(); }
            catch { return new List<string>(); }
        }

        public static string Tool(string name) { return Path.Combine(Environment.SystemDirectory, name); }

        public static int Exec(string exe, string args)
        {
            var psi = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true };
            using (Process p = Process.Start(psi)) { if (!p.WaitForExit(60000)) { try { p.Kill(); } catch { } return -1; } return p.ExitCode; }
        }

        public static List<string> UnloadHives()
        {
            for (int i = 0; i < 4; i++)
            {
                List<string> left = LoadedHives();
                if (left.Count == 0) return left;
                foreach (string h in left) { try { Exec(Tool("reg.exe"), "unload \"HKLM\\" + h + "\""); } catch { } }
                if (LoadedHives().Count > 0) Thread.Sleep(700);
            }
            return LoadedHives();
        }

        public static bool DeleteFolder(string dir)
        {
            for (int i = 0; i < 4; i++)
            {
                try
                {
                    if (!Directory.Exists(dir)) return true;
                    foreach (string f in Directory.GetFiles(dir, "*", SearchOption.AllDirectories)) File.SetAttributes(f, FileAttributes.Normal);
                    Directory.Delete(dir, true);
                    return true;
                }
                catch { Thread.Sleep(500); }
            }
            return !Directory.Exists(dir);
        }
    }

    public class CollectionRun
    {
        public readonly CollectOptions Options;
        public readonly List<Stage> Stages;
        public string Folder;
        public event Action<EngineLine> Line;
        public event Action<Stage> StageStarted;

        readonly string script;
        readonly object gate = new object();
        readonly List<string> log = new List<string>();
        Process current;
        volatile bool stopNow, stopAfter;
        public bool Stopped { get { return stopNow || stopAfter; } }
        public int Problems;
        readonly List<string> imageFacts = new List<string>();
        DriveMap map;

        public CollectionRun(byte[] coreScript, CollectOptions o)
        {
            Options = o; Stages = CommandBuilder.Plan(o);
            work = Path.Combine(o.TempOnOutput ? o.OutputRoot : Path.GetTempPath(), (o.TempOnOutput ? "_temp_" : "DaleelGUI_") + Guid.NewGuid().ToString("N").Substring(0, 8));
            script = Path.Combine(work, "Daleel.ps1");
            core = coreScript;
        }
        readonly string work;
        readonly byte[] core;

        public void StopAfterStage() { stopAfter = true; }

        public void StopNow()
        {
            stopNow = true;
            lock (gate) { if (current != null) Kill(current); }
        }

        static void Kill(Process p)
        {
            try { if (!p.HasExited) Cleanup.Exec(Cleanup.Tool("taskkill.exe"), "/PID " + p.Id + " /T /F"); } catch { }
            try { if (!p.HasExited) p.Kill(); } catch { }
        }

        void Say(string s)
        {
            EngineLine l = EngineLine.Parse(s);
            lock (log) log.Add(DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "Z " + l.Text);
            if (l.Kind == LineKind.Error) Problems++;
            Action<EngineLine> h = Line; if (h != null) h(l);
        }

        static string Shell()
        {
            string p = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            return File.Exists(p) ? p : "powershell.exe";
        }

        ProcessStartInfo Psi(string command)
        {
            var psi = new ProcessStartInfo(Shell(), "-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command + "\"") {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true,
                StandardOutputEncoding = new UTF8Encoding(false), StandardErrorEncoding = new UTF8Encoding(false), WorkingDirectory = work
            };
            psi.EnvironmentVariables["TEMP"] = work;
            psi.EnvironmentVariables["TMP"] = work;
            return psi;
        }

        int Launch(string command, Action<string> onLine)
        {
            using (var p = new Process { StartInfo = Psi(command) })
            {
                p.OutputDataReceived += (s, e) => { if (!string.IsNullOrWhiteSpace(e.Data)) onLine(e.Data); };
                p.ErrorDataReceived += (s, e) => { if (!string.IsNullOrWhiteSpace(e.Data) && !e.Data.StartsWith("#< CLIXML", StringComparison.Ordinal) && !e.Data.StartsWith("<Objs", StringComparison.Ordinal)) onLine("[!] " + e.Data); };
                lock (gate)
                {
                    if (stopNow) return -1;
                    p.Start(); current = p;
                }
                p.StandardInput.Close();
                p.BeginOutputReadLine(); p.BeginErrorReadLine();
                p.WaitForExit();
                lock (gate) current = null;
                return p.ExitCode;
            }
        }

        int RunTool(string exe, string args)
        {
            using (var p = new Process { StartInfo = new ProcessStartInfo(Cleanup.Tool(exe), args) { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = work } })
            {
                try { lock (gate) { if (stopNow) return -1; p.Start(); current = p; } }
                catch (System.ComponentModel.Win32Exception) { return -1; }
                p.WaitForExit();
                lock (gate) current = null;
                return p.ExitCode;
            }
        }

        public string Execute()
        {
            DateTime start = DateTime.UtcNow;
            string status = "Failed", disk = null;
            var done = new List<string>();
            try
            {
                Directory.CreateDirectory(work);
                File.WriteAllBytes(script, core);
                string baseName = Path.Combine(Options.OutputRoot, "Daleel_" + Options.Mode + "_" + DateTime.Now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture));
                Folder = baseName; for (int i = 2; Directory.Exists(Folder); i++) Folder = baseName + "_" + i;
                Directory.CreateDirectory(Folder);

                if (Options.Mode == SourceMode.Image && Preflight.Virtual.Contains(Preflight.Ext(Options.Paths[0])))
                {
                    bool detached = false;
                    Launch("if (-not (Get-DiskImage -ImagePath " + CommandBuilder.Quote(Options.Paths[0]) + ").Attached) { 'DETACHED' }", s => { if (s.Trim('\uFEFF', ' ') == "DETACHED") detached = true; });
                    if (detached) disk = Options.Paths[0];
                }
                bool allOk = true;
                foreach (Stage s in Stages)
                {
                    if (Stopped) break;
                    Action<Stage> h = StageStarted; if (h != null) h(s);
                    string dir = Path.Combine(Folder, s.Folder), cmd = CommandBuilder.Build(script, Options, s, dir);
                    Directory.CreateDirectory(dir);
                    Say("[#] Stage: " + s.Name);
                    Say("[*] " + cmd);
                    if (s.Raw)
                    {
                        if (Options.Direct)
                        {
                            bool good = FromImage(s, dir, done);
                            if (stopNow || !good) { allOk = false; break; }
                            continue;
                        }
                        var raw = new RawCopier(Path.GetPathRoot(Environment.SystemDirectory), dir, Options.Modules, RunTool, Say, () => stopNow);
                        bool enough = raw.Run();
                        done.Add(s.Name + ": " + (stopNow ? "stopped before it finished, " : "") + raw.Copied + " copied, " + raw.Failed + " not copied" + (enough ? "" : ", not enough free space"));
                        if (stopNow) break;
                        allOk &= enough;
                        continue;
                    }
                    var seen = new HashSet<string>();
                    bool begun = false;
                    int code = Launch(cmd, t => {
                        if (!begun && !t.TrimStart('\uFEFF').StartsWith("[", StringComparison.Ordinal)) return;
                        begun = true;
                        Say(t);
                        EngineLine l = EngineLine.Parse(t); if (l.Finished != null) lock (seen) seen.Add(l.Finished);
                        string w = EngineLine.LimitWarning(l.Text, Options.MaxEvents); if (w != null) Say("[!] " + w);
                    });
                    if (stopNow) { done.Add(s.Name + ": stopped before it finished"); break; }
                    bool csv = Directory.GetFiles(dir, "*.csv").Length > 0;
                    List<string> missing = s.Modules.Where(m => !seen.Contains(m)).ToList();
                    bool ok = missing.Count == 0 && (csv || s.Modules.Count > 0);
                    if (missing.Count > 0) Say("[-] " + s.Name + " ended early. Not completed: " + string.Join(", ", missing));
                    else if (!csv) Say((s.Modules.Count > 0 ? "[!] " : "[-] ") + s.Name + " produced no data");
                    allOk &= ok;
                    done.Add(s.Name + ": " + (ok ? "finished" : "did not finish") + " (exit code " + code + ")");
                }
                status = Stopped && (stopNow || done.Count < Stages.Count) ? "Stopped" : allOk ? "Completed" : "Failed";
            }
            catch (Exception ex) { Say("[-] " + ex.Message); }
            finally
            {
                if (stopNow || Cleanup.LoadedHives().Count > 0)
                {
                    Say("[*] Cleaning up ...");
                    List<string> left = Cleanup.UnloadHives();
                    if (left.Count > 0) Say("[-] Still loaded, close programs that use them: " + string.Join(", ", left));
                    if (disk != null)
                    {
                        stopNow = false; stopAfter = true;
                        try { Launch("$i = Get-DiskImage -ImagePath " + CommandBuilder.Quote(disk) + "; if ($i.Attached) { $i | Dismount-DiskImage | Out-Null; '[+] Image detached' }", Say); }
                        catch (Exception ex) { Say("[-] The image may still be attached: " + ex.Message); }
                    }
                }
                if (map != null) { string l = map.Letter; map.Dispose(); if (map.Letter != null) Say("[!] The temporary drive letter " + l + " could not be removed. It disappears when you sign out."); }
                if (!Cleanup.DeleteFolder(work)) Say("[!] Could not delete the temporary folder " + work);
                Say(status == "Completed" ? "[+] Collection completed" : status == "Stopped" ? "[!] Collection stopped. Finished stages were kept." : "[-] Collection did not finish. Check the messages above.");
                try { if (Folder != null && Directory.Exists(Folder)) WriteRecords(start, status, done); }
                catch (Exception ex) { Problems++; status = "Failed"; Say("[-] Could not write the run record: " + ex.Message); }
            }
            return status;
        }

        bool FromImage(Stage s, string dir, List<string> done)
        {
            RawCopier raw; bool enough;
            try
            {
                using (WindowsImage w = WindowsImage.Open(Options.Paths[0], Say, Options.Mode == SourceMode.File))
                {
                    Disk d = w.Disk;
                    imageFacts.Add("Image         : " + d.Kind + ", " + d.Length.ToString(CultureInfo.InvariantCulture) + " bytes, " + d.Files.Count + " part(s): " + string.Join(", ", d.Files.Select(Path.GetFileName)));
                    var ad1 = w.Volume as Ad1Volume;
                    if (ad1 == null) imageFacts.Add("Partition     : starts at byte " + w.Offset.ToString(CultureInfo.InvariantCulture));
                    else if (ad1.Where != "") imageFacts.Add("Windows found : in " + ad1.Where);
                    if (d.StoredMd5 + d.StoredSha1 != "") imageFacts.Add("Stored hashes : " + (d.StoredMd5 == "" ? "" : "MD5 " + d.StoredMd5 + "  ") + (d.StoredSha1 == "" ? "" : "SHA-1 " + d.StoredSha1));
                    foreach (string x in imageFacts) Say("[*] " + x);
                    if (w.Others > 0) Say("[!] This image holds " + (w.Others + 1) + " Windows installations. Only the first one is examined. " + (ad1 == null ? "To examine another, mount the image and enter that drive letter." : "To examine another, export its files and choose that folder.") + "");
                    if (Options.VerifyImage)
                    {
                        bool ok; Say("[*] Checking the image hash. This reads the whole image.");
                        List<string> r = w.Verify(Say, () => stopNow, out ok);
                        if (r == null) { imageFacts.Add("Image hash    : check stopped before it finished"); done.Add(s.Name + ": stopped before it finished"); return false; }
                        foreach (string x in r) { imageFacts.Add("Image hash    : " + x); Say((ok ? "[+] " : "[-] ") + "Image hash: " + x); }
                        if (!ok) { Say("[-] The image was changed or damaged after it was made. Nothing was collected."); done.Add(s.Name + ": refused, the image does not match its stored hash"); return false; }
                    }
                    else if (ad1 == null) imageFacts.Add("Image hash    : not checked in this run");
                    raw = new RawCopier(w.Volume, dir, Options.Mode == SourceMode.File ? null : Options.Modules, Say, () => stopNow);
                    enough = raw.Run();
                    if (ad1 != null) { string x = "File hashes   : " + ad1.Matched + " copied files match the hash stored in the image, " + ad1.NoHash + " have no stored hash. Files that do not match are not copied."; imageFacts.Add(x); Say("[*] " + x); imageFacts.Add("File times    : read as UTC. The created time is the third time stored by AD1, which can instead be the time the file record last changed."); }
                }
            }
            catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; Say("[-] The image could not be read: " + ex.Message); done.Add(s.Name + ": failed"); return false; }
            done.Add(s.Name + ": " + (stopNow ? "stopped before it finished, " : "") + raw.Copied + " copied, " + raw.Failed + " not copied" + (enough ? "" : ", not enough free space"));
            if (stopNow || !enough) return false;
            if (Options.Mode == SourceMode.File) { Options.ImageRoot = dir; if (raw.Copied == 0) Say("[-] No files could be copied from the image."); return raw.Copied > 0; }
            if (!raw.HasSystem) { Say("[-] The SYSTEM registry hive could not be copied from the image, so the artifacts cannot be parsed."); return false; }
            map = DriveMap.Create(dir);
            Options.ImageRoot = map == null ? dir : map.Letter + "\\";
            if (map == null) Say("[!] No temporary drive letter could be made, so paths in the results start with the output folder.");
            else { string x = map.Letter + "\\C is a temporary name for " + dir + "\\C. In the results it stands for the examined Windows drive."; imageFacts.Add("Paths         : " + x); Say("[*] " + x); }
            return true;
        }

        void WriteRecords(DateTime start, string status, List<string> done)
        {
            Func<DateTime, string> f = d => d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC";
            var t = new List<string> {
                "Daleel GUI run record", "Status        : " + status, "Started       : " + f(start), "Ended         : " + f(DateTime.UtcNow),
                "Examiner host : " + Environment.MachineName + " (" + Environment.UserDomainName + "\\" + Environment.UserName + ")",
                "Mode          : " + Options.Mode, "Source        : " + (Options.Mode == SourceMode.Live ? "this machine" : string.Join(" | ", Options.Paths)),
                "Core SHA-256  : " + Hex(core) };
            if (Options.KitRecord != "") t.Add("USB kit       : " + Options.KitRecord);
            if (Options.Mode == SourceMode.Live) t.Add("Temp files    : " + (Options.TempOnOutput ? "on the output drive" : "in the Windows Temp folder of this computer"));
            t.AddRange(imageFacts); t.Add(""); t.Add("Stages");
            t.AddRange(done.Select(x => "  " + x));
            t.Add(""); t.Add("Commands (script path is a temporary copy of the core)");
            t.AddRange(Stages.Select(s => "  " + CommandBuilder.Build(script, Options, s, Path.Combine(Folder, s.Folder))));
            File.WriteAllLines(Path.Combine(Folder, "run_record.txt"), t, new UTF8Encoding(true));
            lock (log) File.WriteAllLines(Path.Combine(Folder, "run_log.txt"), log, new UTF8Encoding(true));
            var h = new List<string>();
            foreach (string p in Directory.GetFiles(Folder, "*", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                using (FileStream s = File.OpenRead(p)) using (SHA256 a = SHA256.Create())
                    h.Add(BitConverter.ToString(a.ComputeHash(s)).Replace("-", "") + "  " + p.Substring(Folder.Length + 1));
            File.WriteAllLines(Path.Combine(Folder, "run_hashes_sha256.txt"), h, new UTF8Encoding(true));
        }

        static string Hex(byte[] b) { using (SHA256 a = SHA256.Create()) return BitConverter.ToString(a.ComputeHash(b)).Replace("-", ""); }
    }
}
