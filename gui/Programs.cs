using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace DaleelGui
{
    public class HiveFile
    {
        public class Key { public string Name; internal int At; }
        readonly byte[] b; readonly int end;
        public HiveFile(byte[] data)
        {
            b = data;
            if (b.Length < 4096 + 32 || Encoding.ASCII.GetString(b, 0, 4) != "regf") throw new InvalidDataException("Not a registry hive.");
            end = b.Length;
        }
        int I(int p) { if (p < 0 || p + 4 > end) throw new InvalidDataException("Damaged registry hive."); return BitConverter.ToInt32(b, p); }
        int W(int p) { if (p < 0 || p + 2 > end) throw new InvalidDataException("Damaged registry hive."); return BitConverter.ToUInt16(b, p); }
        int Cell(int off) { if (off < 0 || off > end - 4096 - 8) throw new InvalidDataException("Damaged registry hive."); return 4096 + off + 4; }
        string Txt(int p, int n, bool ascii) { if (p < 0 || n < 0 || p > end - n) throw new InvalidDataException("Damaged registry hive."); return (ascii ? Encoding.GetEncoding(28591) : Encoding.Unicode).GetString(b, p, n); }
        Key At(int off) { int p = Cell(off); if (W(p) != 0x6B6E) throw new InvalidDataException("Damaged registry hive."); return new Key { At = p, Name = Txt(p + 76, W(p + 72), (W(p + 2) & 0x20) != 0) }; }
        public Key Root { get { return At(I(36)); } }

        public List<Key> Keys(Key k)
        {
            var r = new List<Key>();
            if (k != null && I(k.At + 20) > 0) Sub(I(k.At + 28), r, 0);
            return r;
        }
        void Sub(int off, List<Key> r, int depth)
        {
            int p = Cell(off), sig = W(p), n = W(p + 2); if (depth > 4) return;
            for (int i = 0; i < n; i++)
            {
                if (sig == 0x6972) Sub(I(p + 4 + 4 * i), r, depth + 1);
                else if (sig == 0x666C || sig == 0x686C || sig == 0x696C)
                    try { r.Add(At(I(p + 4 + (sig == 0x696C ? 4 : 8) * i))); } catch (InvalidDataException) { }
            }
        }

        public Key Find(Key from, string path)
        {
            foreach (string s in path.Split('\\')) { from = Keys(from).FirstOrDefault(k => string.Equals(k.Name, s, StringComparison.OrdinalIgnoreCase)); if (from == null) return null; }
            return from;
        }

        public Dictionary<string, string> Values(Key k)
        {
            var r = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            if (k == null) return r;
            int n = I(k.At + 36); if (n <= 0) return r;
            int list = Cell(I(k.At + 40));
            for (int i = 0; i < n && i < 20000; i++)
                try
                {
                    int p = Cell(I(list + 4 * i)); if (W(p) != 0x6B76) continue;
                    int len = I(p + 4), type = I(p + 12); bool inside = len < 0; len &= 0x7FFFFFFF;
                    int at = inside ? p + 8 : Cell(I(p + 8)); if (inside && len > 4 || len > 16344) continue;
                    string name = Txt(p + 20, W(p + 2), (W(p + 16) & 1) != 0);
                    if (type == 1 || type == 2 || type == 7) r[name] = Txt(at, len & ~1, false).Split('\0')[0];
                    else if (type == 4 && len == 4) r[name] = I(at).ToString(System.Globalization.CultureInfo.InvariantCulture);
                }
                catch (InvalidDataException) { }
            return r;
        }
    }

    public static class Programs
    {
        const string Ext = "exe|sys|dll|com|bat|cmd|ps1|vbs|js|scr|hta|msc|cpl";

        public static IEnumerable<string> Paths(string command, string user)
        {
            if (string.IsNullOrEmpty(command)) return new string[0];
            string c = command.Replace("\0", " ").Trim(), home = user == null ? null : "C:\\Users\\" + user;
            c = Regex.Replace(c, @"^""?\\\?\?\\", m => m.Value.StartsWith("\"") ? "\"" : "");
            c = Regex.Replace(c, @"^""?\\SystemRoot\\", m => (m.Value.StartsWith("\"") ? "\"" : "") + "C:\\Windows\\", RegexOptions.IgnoreCase);
            c = Regex.Replace(c, @"^system32\\", "C:\\Windows\\System32\\", RegexOptions.IgnoreCase);
            var env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { { "SystemRoot", "C:\\Windows" }, { "windir", "C:\\Windows" }, { "SystemDrive", "C:" }, { "ProgramFiles", "C:\\Program Files" }, { "ProgramW6432", "C:\\Program Files" },
                { "ProgramFiles(x86)", "C:\\Program Files (x86)" }, { "CommonProgramFiles", "C:\\Program Files\\Common Files" }, { "ProgramData", "C:\\ProgramData" }, { "AllUsersProfile", "C:\\ProgramData" }, { "Public", "C:\\Users\\Public" } };
            if (home != null) { env["UserProfile"] = home; env["AppData"] = home + "\\AppData\\Roaming"; env["LocalAppData"] = home + "\\AppData\\Local"; env["Temp"] = env["Tmp"] = home + "\\AppData\\Local\\Temp"; }
            c = Regex.Replace(c, "%([^%]{1,40})%", m => { string v; return env.TryGetValue(m.Groups[1].Value, out v) ? v : m.Value; });
            var r = new List<string>();
            Match first = Regex.Match(c, "^\\s*\"([^\"]+)\"");
            if (!first.Success) first = Regex.Match(c, "^\\s*(.+?\\.(?:" + Ext + "))(?:\\s|$|,)", RegexOptions.IgnoreCase);
            if (first.Success) r.Add(first.Groups[1].Value);
            foreach (Match m in Regex.Matches(c, "[A-Za-z]:\\\\[^\"<>|*?:]+?\\.(?:" + Ext + ")(?=$|[\\s\",;)'])", RegexOptions.IgnoreCase)) r.Add(m.Value);
            return r.Select(x => x.Trim().Replace('/', '\\')).Where(x => x.StartsWith("C:\\", StringComparison.OrdinalIgnoreCase) && x.IndexOf("\\..\\", StringComparison.Ordinal) < 0)
                    .Select(x => { string p = x.Substring(3); string leaf = p.Substring(p.LastIndexOf('\\') + 1); return leaf.IndexOf('.') < 0 ? p + ".exe" : p; }).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }

        static HiveFile Open(string path, Action<string> say)
        {
            if (!File.Exists(path)) return null;
            try { return new HiveFile(File.ReadAllBytes(path)); } catch (InvalidDataException ex) { say("[!] Program files: " + Path.GetFileName(path) + ": " + ex.Message); return null; }
        }

        public static List<string> Find(string copied, bool services, bool autoruns, bool tasks, Action<string> say)
        {
            var r = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Action<string, string> add = (c, u) => { foreach (string p in Paths(c, u)) r.Add(p); };
            Action<string, Action> part = (what, a) => { try { a(); } catch (InvalidDataException ex) { say("[!] Program files, " + what + ": " + ex.Message); } };
            if (services) part("services", () =>
            {
                HiveFile h = Open(copied + "\\Windows\\System32\\config\\SYSTEM", say); if (h == null) return;
                string cur; h.Values(h.Find(h.Root, "Select")).TryGetValue("Current", out cur); int n; if (!int.TryParse(cur, out n)) n = 1;
                foreach (HiveFile.Key k in h.Keys(h.Find(h.Root, "ControlSet" + n.ToString("D3") + "\\Services")))
                {
                    string v;
                    if (h.Values(k).TryGetValue("ImagePath", out v)) add(v, null); else continue;
                    if (h.Values(h.Find(k, "Parameters")).TryGetValue("ServiceDll", out v)) add(v, null);
                }
            });
            if (autoruns)
            {
                Action<string, string, string> run = (file, prefix, user) => part(Path.GetFileName(file), () =>
                {
                    HiveFile h = Open(file, say); if (h == null) return;
                    foreach (string p in new[] { "Microsoft\\Windows\\CurrentVersion\\Run", "Microsoft\\Windows\\CurrentVersion\\RunOnce", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run" })
                        foreach (string v in h.Values(h.Find(h.Root, prefix + p)).Values) add(v, user);
                    if (user != null) return;
                    Dictionary<string, string> w = h.Values(h.Find(h.Root, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon")); string x;
                    foreach (string n in new[] { "Shell", "Userinit", "Taskman", "AppSetup" }) if (w.TryGetValue(n, out x)) add(x, null);
                    foreach (HiveFile.Key k in h.Keys(h.Find(h.Root, "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options"))) if (h.Values(k).TryGetValue("Debugger", out x)) add(x, null);
                });
                run(copied + "\\Windows\\System32\\config\\SOFTWARE", "", null);
                if (Directory.Exists(copied + "\\Users")) foreach (string u in Directory.GetDirectories(copied + "\\Users")) run(u + "\\NTUSER.DAT", "Software\\", Path.GetFileName(u));
            }
            string td = copied + "\\Windows\\System32\\Tasks";
            if (tasks && Directory.Exists(td)) foreach (string f in Directory.GetFiles(td, "*", SearchOption.AllDirectories))
            {
                string x; try { x = File.ReadAllText(f); } catch (IOException) { continue; }
                foreach (Match m in Regex.Matches(x, "<Exec>(.*?)</Exec>", RegexOptions.Singleline))
                    foreach (string n in new[] { "Command", "Arguments" })
                    {
                        Match e = Regex.Match(m.Groups[1].Value, "<" + n + ">(.*?)</" + n + ">", RegexOptions.Singleline);
                        if (e.Success) add(System.Net.WebUtility.HtmlDecode(e.Groups[1].Value), null);
                    }
            }
            return r.OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }
    }
}
