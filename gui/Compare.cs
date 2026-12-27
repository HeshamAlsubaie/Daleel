using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;

namespace DaleelGui
{
    public enum Difference { OnlyHere, OnlyOther, Changed, Same }

    public class CompareItem { public Difference Kind; public string Artifact, Item, Here = "", Other = ""; public Row Row; }

    public class CompareResult
    {
        public List<CompareItem> Items = new List<CompareItem>();
        public List<string> Compared = new List<string>(), MissingHere = new List<string>(), MissingOther = new List<string>(), Problems = new List<string>();
        public string HereName = "", OtherName = "";
    }

    public static class Comparer2
    {
        static readonly string[] Defs = {
            "Services|Name|ImagePath,ServiceDll,Start", "Autoruns|Category,Location,Name|Command", "ScheduledTasks|Task|Actions,Enabled", "InstalledSoftware|Name|Version",
            "Prefetch|Executable|", "StartupInfo|Program|CommandLine", "RADAR|Program|", "Amcache|Path|SHA1", "ShimCache|Path|", "BAM_DAM|Path|", "PCA|Path|", "UserAssist|Program|",
            "USBDevices|Serial|", "SAM|User|Disabled", "NetworkProfiles|ProfileName|GatewayMAC", "RDPClient|Host|", "RemoteAccess|Tool,RemoteIdOrIP|",
            "Processes|Path|SHA256", "Network|RemoteAddress|", "DnsCache|Name|" };

        static readonly RegexOptions O = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Compiled;
        static readonly Regex User = new Regex(@"\\Users\\(?!Public\\|Default\\)[^\\]+\\", O), Volume = new Regex(@"^(\\VOLUME\{[^}]*\}|\\Device\\HarddiskVolume\d+|[a-z]:(\\C(?=\\(Windows|Users|ProgramData|Program Files)))?)\\", O),
            Sid = new Regex(@"S-1-5-21-\d+-\d+-\d+", O), PerUser = new Regex(@"_[0-9a-f]{4,8}$", O);

        public static string Norm(string s) { return Sid.Replace(User.Replace(Volume.Replace((s ?? "").Trim(), "?:\\"), "\\Users\\*\\"), "S-1-5-21-*").ToLowerInvariant(); }

        class Side { public Row First; public string Item; public SortedDictionary<string, string> Detail = new SortedDictionary<string, string>(StringComparer.Ordinal); }

        static Dictionary<string, Side> Read(string path, string label, string artifact, string[] id, string[] detail, CancellationToken stop)
        {
            var d = new Dictionary<string, Side>(); int total = 0; int[] a = null, b = null; bool bad = false;
            string[] head = Csv.Scan(path, label, "", stop, ref total, (r, m) => {
                if (a == null) { a = id.Select(c => Array.IndexOf(r.Header, c)).ToArray(); b = detail.Select(c => Array.IndexOf(r.Header, c)).ToArray(); bad = a.Concat(b).Any(i => i < 0); }
                if (bad) return;
                string[] ids = a.Select(i => r.Cells[i]).ToArray();
                if (ids[ids.Length - 1].Trim() == "") return;
                string key = string.Join("|", ids.Select(Norm));
                if (artifact == "Services") key = PerUser.Replace(key, "");
                Side s; if (!d.TryGetValue(key, out s)) d[key] = s = new Side { First = r, Item = string.Join(" | ", ids) };
                string text = string.Join(" | ", b.Select(i => r.Cells[i]).Where(x => x != ""));
                if (text != "") s.Detail[Norm(text)] = text;
            });
            return bad || head.Length == 0 || id.Concat(detail).Any(c => Array.IndexOf(head, c) < 0) ? null : d;
        }

        static string Computer(IDictionary<string, string> files, CancellationToken stop)
        {
            string p, name = ""; int n = 0;
            if (!files.TryGetValue("SystemInfo", out p)) return "";
            try { Csv.Scan(p, "", "", stop, ref n, (r, m) => { int i = Array.IndexOf(r.Header, "ComputerName"); if (r.Number == 1 && i >= 0) name = r.Cells[i]; }); }
            catch (IOException) { } catch (UnauthorizedAccessException) { }
            return name;
        }

        public static CompareResult Run(IDictionary<string, string> here, IDictionary<string, string> other, Func<string, string> label, CancellationToken stop)
        {
            var r = new CompareResult { HereName = Computer(here, stop), OtherName = Computer(other, stop) };
            foreach (string def in Defs)
            {
                string[] x = def.Split('|'); string art = x[0], a, b, name = label(art);
                bool ha = here.TryGetValue(art, out a), hb = other.TryGetValue(art, out b);
                if (!ha && !hb) continue;
                if (!ha) { r.MissingHere.Add(name); continue; }
                if (!hb) { r.MissingOther.Add(name); continue; }
                string[] id = x[1].Split(','), detail = x[2].Split(new[] { ',' }, StringSplitOptions.RemoveEmptyEntries);
                Dictionary<string, Side> p, q;
                try { p = Read(a, name, art, id, detail, stop); q = Read(b, name, art, id, detail, stop); }
                catch (IOException ex) { r.Problems.Add(name + ": " + ex.Message); continue; }
                catch (UnauthorizedAccessException ex) { r.Problems.Add(name + ": " + ex.Message); continue; }
                if (p == null || q == null) { r.Problems.Add(name + ": unexpected columns"); continue; }
                r.Compared.Add(name);
                foreach (var k in p)
                {
                    Side o; bool both = q.TryGetValue(k.Key, out o);
                    r.Items.Add(new CompareItem { Artifact = name, Item = k.Value.Item, Row = k.Value.First, Here = Text(k.Value), Other = both ? Text(o) : "",
                        Kind = !both ? Difference.OnlyHere : k.Value.Detail.Keys.SequenceEqual(o.Detail.Keys) ? Difference.Same : Difference.Changed });
                }
                foreach (var k in q) if (!p.ContainsKey(k.Key)) r.Items.Add(new CompareItem { Kind = Difference.OnlyOther, Artifact = name, Item = k.Value.Item, Row = k.Value.First, Other = Text(k.Value) });
            }
            return r;
        }

        public class Stacked { public string Artifact, Item; public Row First; public int Compared; public List<string> On = new List<string>(); }

        public static List<Stacked> Stack(List<Machine> all, Func<string, string> label, Action<string> progress, List<string> problems, CancellationToken stop)
        {
            var r = new List<Stacked>();
            foreach (string def in Defs)
            {
                string[] x = def.Split('|'), id = x[1].Split(','); string name = label(x[0]);
                var items = new Dictionary<string, Stacked>(); var have = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (Machine m in all)
                {
                    string p; if (!m.ByKey.TryGetValue(x[0], out p)) continue;
                    progress(m.Name + ", " + name);
                    Dictionary<string, Side> d;
                    try { d = Read(p, name, x[0], id, new string[0], stop); }
                    catch (IOException ex) { problems.Add(m.Name + ", " + name + ": " + ex.Message); continue; }
                    catch (UnauthorizedAccessException ex) { problems.Add(m.Name + ", " + name + ": " + ex.Message); continue; }
                    if (d == null) { problems.Add(m.Name + ", " + name + ": unexpected columns"); continue; }
                    have.Add(m.Name);
                    foreach (var k in d) { Stacked s; if (!items.TryGetValue(k.Key, out s)) items[k.Key] = s = new Stacked { Artifact = name, Item = k.Value.Item, First = k.Value.First }; if (!s.On.Contains(m.Name, StringComparer.OrdinalIgnoreCase)) s.On.Add(m.Name); }
                }
                foreach (Stacked s in items.Values) s.Compared = have.Count;
                r.AddRange(items.Values.OrderBy(s => s.On.Count).ThenBy(s => s.Item, StringComparer.OrdinalIgnoreCase));
            }
            return r;
        }

        static string Text(Side s) { return s.Detail.Count == 0 ? "found" : string.Join("; ", s.Detail.Values.Take(5)) + (s.Detail.Count > 5 ? "; and " + (s.Detail.Count - 5) + " more" : ""); }
    }
}
