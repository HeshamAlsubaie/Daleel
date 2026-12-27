using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;

namespace DaleelGui
{
    public class Machine
    {
        public string Folder, Name = "", Mode = "", System = "", Collected = "", Problem = "";
        public long Rows;
        public List<string> Files = new List<string>();
        public Dictionary<string, string> ByKey = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public string Timeline;

        public static Machine Load(string folder, CancellationToken stop)
        {
            folder = folder.TrimEnd('\\');
            var m = new Machine { Folder = folder };
            try
            {
                if (!Directory.Exists(folder)) throw new DirectoryNotFoundException("The folder was not found.");
                string raw = "\\" + RawCopier.Folder + "\\";
                foreach (string p in Directory.GetFiles(folder, "*.csv", SearchOption.AllDirectories).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    string n = Path.GetFileName(p), key = Path.GetFileNameWithoutExtension(p); int count = 0;
                    if (p.IndexOf(raw, folder.Length, StringComparison.OrdinalIgnoreCase) >= 0 || n.StartsWith("analyst_", StringComparison.OrdinalIgnoreCase) || n == "hashes_sha256.csv") continue;
                    if (n == "00_Summary.csv")
                    {
                        Csv.Scan(p, "", "", stop, ref count, (r, x) => { long v; if (r.Cells.Length > 1 && !r.Cells[0].StartsWith("00_", StringComparison.Ordinal) && long.TryParse(r.Cells[1], out v)) m.Rows += v; });
                        continue;
                    }
                    if (n == DaleelGui.Timeline.FileName) { if (m.Timeline == null || new FileInfo(p).Length > new FileInfo(m.Timeline).Length) m.Timeline = p; continue; }
                    m.Files.Add(p); if (!m.ByKey.ContainsKey(key)) m.ByKey[key] = p;
                    if (key != "SystemInfo") continue;
                    Csv.Scan(p, "", "", stop, ref count, (r, x) => {
                        if (r.Number != 1) return;
                        Func<string, string> g = h => { int i = Array.IndexOf(r.Header, h); return i < 0 ? "" : r.Cells[i]; };
                        m.Name = g("ComputerName").Trim(); m.Mode = g("Mode"); m.System = (g("ProductName") + " " + g("DisplayVersion")).Trim(); m.Collected = g("CollectedUTC");
                    });
                }
                if (m.Files.Count == 0) m.Problem = "This folder has no artifact results.";
            }
            catch (IOException ex) { m.Problem = ex.Message; }
            catch (UnauthorizedAccessException ex) { m.Problem = ex.Message; }
            if (m.Name == "" || m.Name == "IMAGE") m.Name = Path.GetFileName(folder);
            return m;
        }

        static bool IsCollection(string d)
        {
            return File.Exists(d + "\\run_record.txt") || File.Exists(d + "\\00_Summary.csv") || File.Exists(d + "\\hashes_sha256.csv") || new[] { "1_Volatile", "2_Artifacts", "3_FileSystem", "1_Files" }.Any(x => Directory.Exists(d + "\\" + x));
        }

        public static List<string> Find(string dir, int depth = 3)
        {
            var r = new List<string>(); dir = dir.TrimEnd('\\');
            if (IsCollection(dir)) { r.Add(dir); return r; }
            if (depth == 0) return r;
            try { foreach (var d in new DirectoryInfo(dir + "\\").GetDirectories().OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase)) if ((d.Attributes & FileAttributes.ReparsePoint) == 0) r.AddRange(Find(d.FullName, depth - 1)); }
            catch (IOException) { if (depth == 3) throw; } catch (UnauthorizedAccessException) { if (depth == 3) throw; }
            return r;
        }
    }

    public class CaseFile
    {
        public const string FileName = "daleel_case.csv";
        public readonly string Folder; readonly AnalystFile file;
        public string Error { get { return file.Error; } }
        public CaseFile(string folder) { Folder = folder.TrimEnd('\\'); file = new AnalystFile(Folder + "\\", FileName, "Folder", "AddedUTC"); }

        public List<string> Items { get { return file.Rows.Select(r => Path.IsPathRooted(r[0]) ? r[0] : Path.Combine(Folder + "\\", r[0])).ToList(); } }

        void Save(List<string[]> old) { try { Directory.CreateDirectory(Folder + "\\"); file.Save(); } catch { file.Rows.Clear(); file.Rows.AddRange(old); throw; } }

        public int Add(IEnumerable<string> folders)
        {
            var old = file.Rows.ToList(); var have = new HashSet<string>(Items, StringComparer.OrdinalIgnoreCase); int n = 0;
            foreach (string f in folders.Select(x => x.TrimEnd('\\')))
            {
                if (!have.Add(f)) continue;
                file.Rows.Add(new[] { f.StartsWith(Folder + "\\", StringComparison.OrdinalIgnoreCase) ? f.Substring(Folder.Length + 1) : f, DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) }); n++;
            }
            if (n > 0) Save(old);
            return n;
        }

        public void Remove(string folder)
        {
            var old = file.Rows.ToList(); int i = Items.FindIndex(x => string.Equals(x.TrimEnd('\\'), folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
            if (i < 0) return;
            file.Rows.RemoveAt(i); Save(old);
        }
    }

    public class CrossResult
    {
        public string[] Header; public List<Row> Rows = new List<Row>();
        public string Text = ""; public List<string> Problems = new List<string>();
    }

    public static class CrossSearch
    {
        public const int Cap = 100000, PerArtifact = 1000;
        static string N(long n) { return n.ToString("#,0", CultureInfo.InvariantCulture); }
        static string[] Join(string a, string[] b) { return new[] { a }.Concat(b).ToArray(); }
        static string Names(IEnumerable<string> n) { var l = n.ToList(); return string.Join(", ", l.Take(8)) + (l.Count > 8 ? " and " + (l.Count - 8) + " more" : ""); }
        static string Capped(int shown, long all) { return shown < all ? " Showing " + N(shown) + "." : ""; }

        public static CrossResult Overview(List<Machine> all)
        {
            var r = new CrossResult { Header = new[] { "Computer", "Collected (UTC)", "Source", "System", "Artifacts", "Rows", "Note", "Folder" } };
            var twice = new HashSet<string>(all.GroupBy(m => m.Name, StringComparer.OrdinalIgnoreCase).Where(g => g.Count() > 1).Select(g => g.Key), StringComparer.OrdinalIgnoreCase);
            foreach (Machine m in all.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ThenBy(x => x.Collected, StringComparer.Ordinal))
                r.Rows.Add(new Row { File = m.Folder + "\\", Artifact = "Machines", Header = r.Header, Cells = new[] { m.Name, m.Collected, m.Mode, m.System, m.Files.Count.ToString(CultureInfo.InvariantCulture), m.Rows.ToString(CultureInfo.InvariantCulture), m.Problem != "" ? "Not used: " + m.Problem : twice.Contains(m.Name) ? "Several collections of this computer" : "", m.Folder } });
            return r;
        }

        public static CrossResult Search(List<Machine> all, string query, Func<string, string> label, Action<string> progress, CancellationToken stop)
        {
            var r = new CrossResult { Header = new[] { "Computer", "Artifact", "Time (UTC)", "Found in", "Value", "Row" } };
            long matched = 0, read = 0; var on = new List<string>(); var off = new List<string>();
            foreach (Machine m in all)
            {
                progress(m.Name);
                CsvPage p = Csv.SearchAll(m.Files.Select(f => new KeyValuePair<string, string>(f, label(f))), query, PerArtifact, stop);
                matched += p.Matched; read += p.Total; r.Problems.AddRange(p.Problems.Select(x => m.Name + ", " + x));
                (p.Matched > 0 ? on : off).Add(p.Matched > 0 ? m.Name + " (" + N(p.Matched) + ")" : m.Name);
                foreach (Row x in p.Rows) { if (r.Rows.Count >= Cap) break; x.View = Join(m.Name, x.View); r.Rows.Add(x); }
            }
            r.Text = N(matched) + (matched == 1 ? " match" : " matches") + " in " + N(read) + " rows." + Capped(r.Rows.Count, matched) + (on.Count > 0 ? "\nFound on: " + Names(on) + "." : "") + (off.Count > 0 ? "\nNot found on: " + Names(off) + "." : "");
            return r;
        }

        public static CrossResult Timeline(List<Machine> all, DateTime? from, DateTime? to, string query, int cap, Action<string> progress, CancellationToken stop)
        {
            var r = new CrossResult(); var keep = new List<KeyValuePair<DateTime, Row>>(); long matched = 0; int undated = 0; var none = new List<string>();
            Action trim = () => { keep = keep.OrderByDescending(k => k.Key).Take(cap).ToList(); };
            foreach (Machine m in all)
            {
                progress(m.Name); int total = 0, time = -1; string name = m.Name;
                if (m.Timeline == null) { none.Add(name); continue; }
                try
                {
                    Csv.Scan(m.Timeline, "Timeline", query, stop, ref total, (x, c) => {
                        if (time < 0) { time = Math.Max(0, Array.IndexOf(x.Header, "TimestampUTC")); if (r.Header == null) r.Header = Join("Computer", x.Header); }
                        DateTime t; if (!Row.TryTime(x.Cells[time], out t)) { undated++; return; }
                        if (from != null && t < from || to != null && t > to) return;
                        matched++; x.View = Join(name, x.Cells); keep.Add(new KeyValuePair<DateTime, Row>(t, x));
                        if (keep.Count >= cap * 2) trim();
                    });
                }
                catch (IOException ex) { r.Problems.Add(name + ": " + ex.Message); }
                catch (UnauthorizedAccessException ex) { r.Problems.Add(name + ": " + ex.Message); }
            }
            if (keep.Count > cap) trim();
            r.Rows = keep.OrderBy(k => k.Key).Select(k => k.Value).ToList(); if (r.Header == null) r.Header = new string[0];
            r.Text = N(matched) + " events, UTC, oldest first." + (r.Rows.Count < matched ? " Only the newest " + N(r.Rows.Count) + " are shown. Set a shorter period to see the rest." : "")
                + "\nTimes come from each computer's own clock. Check for clock differences before you rely on the order of events between computers."
                + (none.Count > 0 ? "\nNo timeline for: " + Names(none) + "." : "") + (undated > 0 ? "\nEvents with an unreadable time that are not shown: " + N(undated) + "." : "");
            return r;
        }

        public static CrossResult Indicators(List<Machine> all, IndicatorSet set, string[] header, Func<string, string> label, Action<string> progress, CancellationToken stop)
        {
            var r = new CrossResult { Header = Join("Computer", header) }; var on = new Dictionary<Indicator, List<string>>(); long hits = 0;
            foreach (Machine m in all)
            {
                string name = m.Name;
                IocResult x = set.Check(m.Files.Select(f => new KeyValuePair<string, string>(f, label(f))), a => progress(name + ", " + a), stop);
                r.Problems.AddRange(x.Problems.Select(p => name + ", " + p));
                foreach (IocHit h in x.Hits) { if (r.Rows.Count >= Cap) break; h.Row.View = Join(name, h.Row.View); r.Rows.Add(h.Row); }
                foreach (Indicator i in set.Items.Where(i => i.Total > 0)) { hits += i.Total; List<string> l; if (!on.TryGetValue(i, out l)) on[i] = l = new List<string>(); if (!l.Contains(name, StringComparer.OrdinalIgnoreCase)) l.Add(name); }
            }
            r.Text = N(on.Count) + " of " + N(set.Items.Count) + " indicators found, in " + N(hits) + " rows." + Capped(r.Rows.Count, hits);
            foreach (var i in on.OrderByDescending(x => x.Value.Count).Take(5)) r.Text += "\n" + i.Key.Value + ": " + Names(i.Value);
            if (on.Count > 5) r.Text += "\nand " + N(on.Count - 5) + " more indicators in the table.";
            if (on.Count == 0) r.Text += "\nNo match does not mean the computers are clean.";
            if (set.Unused.Count > 0) r.Text += "\nLines not used: " + N(set.Unused.Count) + ". The Indicators page lists them.";
            return r;
        }

        public static CrossResult Leads(List<Machine> all, Func<string, string> label, Action<string> progress, CancellationToken stop)
        {
            var r = new CrossResult { Header = new[] { "Level", "Lead", "Computers", "Computer", "Rows", "Decision", "Example", "ATT&CK" } };
            var found = new List<KeyValuePair<Machine, Lead>>(); int part = 0;
            foreach (Machine m in all)
            {
                progress(m.Name);
                LeadScan s = RuleSet.Run(m.ByKey, label, stop);
                var store = new LeadStore(m.Folder); if (store.Error != null) r.Problems.Add(m.Name + ": " + store.Error); else store.Apply(s.Leads);
                if (s.NotChecked.Count > 0) part++;
                r.Problems.AddRange(s.Problems.Select(p => m.Name + ", " + p));
                found.AddRange(s.Leads.Select(l => new KeyValuePair<Machine, Lead>(m, l)));
            }
            foreach (var g in found.GroupBy(x => x.Value.Rule.Id).Select(g => new { All = g.ToList(), Count = g.Select(x => x.Key.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() }).OrderBy(g => g.All[0].Value.Rule.Level).ThenByDescending(g => g.Count))
                foreach (var x in g.All)
                {
                    Row e = x.Value.Rows[0];
                    r.Rows.Add(new Row { File = e.File, Artifact = e.Artifact, Number = e.Number, Header = e.Header, Cells = e.Cells, View = new[] { x.Value.Rule.Level.ToString(), x.Value.Rule.Name, g.Count.ToString(CultureInfo.InvariantCulture), x.Key.Name, x.Value.Total.ToString(CultureInfo.InvariantCulture), x.Value.Decision == "" ? "Not reviewed" : x.Value.Decision, e.View.Length > 3 ? e.View[3] : "", x.Value.Rule.AttackText } });
                }
            r.Text = N(r.Rows.Count) + " leads on " + found.Select(x => x.Key.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count() + " computers. Leads are suggestions, not proof. Open a collection to accept or dismiss its leads."
                + (part > 0 ? "\nSome rules could not run on " + part + " of " + all.Count + " collections, because artifacts are missing there." : "");
            return r;
        }

        public static CrossResult Shared(List<Machine> all, int spread, Func<string, string> label, Action<string> progress, CancellationToken stop)
        {
            var r = new CrossResult { Header = new[] { "Artifact", "Item", "Computers", "Compared", "Found on" } }; int n = 0, single = 0;
            foreach (Comparer2.Stacked s in Comparer2.Stack(all, label, progress, r.Problems, stop))
            {
                if (s.Compared < 2) { single++; continue; }
                int c = s.On.Count;
                if (spread == 0 && c != 1 || spread == 1 && (c < 2 || c == s.Compared) || spread == 2 && c != s.Compared) continue;
                n++; if (r.Rows.Count >= Cap) continue;
                r.Rows.Add(new Row { File = s.First.File, Artifact = s.First.Artifact, Number = s.First.Number, Header = s.First.Header, Cells = s.First.Cells, View = new[] { s.Artifact, s.Item, c.ToString(CultureInfo.InvariantCulture), s.Compared.ToString(CultureInfo.InvariantCulture), Names(s.On) } });
            }
            r.Text = N(n) + (n == 1 ? " item." : " items.") + Capped(r.Rows.Count, n) + " Compared = computers that have results for that artifact. An item on one computer only is worth a look, but it is not proof of an attack.";
            if (single > 0) r.Text += "\nLeft out: " + N(single) + (single == 1 ? " item from" : " items from") + " artifacts that only one computer has.";
            return r;
        }
    }
}
