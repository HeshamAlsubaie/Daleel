using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DaleelGui
{
    public static class Words
    {
        public static string F(string text, params object[] args) { return string.Format(CultureInfo.InvariantCulture, text, args); }
        public static string Count(int n, string one, string many) { return n.ToString("#,0", CultureInfo.InvariantCulture) + " " + (n == 1 ? one : many); }
    }

    public static class SafeText
    {
        const char Lrm = '\u200E';

        static bool IsRtl(char c) { return (c >= '\u0590' && c <= '\u08FF') || (c >= '\uFB1D' && c <= '\uFDFF') || (c >= '\uFE70' && c <= '\uFEFC'); }

        static bool IsControl(char c) { return (c >= '\u202A' && c <= '\u202E') || (c >= '\u2066' && c <= '\u2069') || c == '\u200E' || c == '\u200F' || c == '\u061C'; }

        public static string Show(string s)
        {
            if (string.IsNullOrEmpty(s)) return s ?? "";
            bool rtl = false, control = false;
            foreach (char c in s) { if (IsControl(c)) control = true; else if (IsRtl(c)) rtl = true; }
            if (!rtl && !control) return s;
            var b = new StringBuilder(s.Length + 16);
            if (rtl) b.Append(Lrm);
            foreach (char c in s)
            {
                if (IsControl(c)) { b.Append("[U+").Append(((int)c).ToString("X4", CultureInfo.InvariantCulture)).Append(']'); if (rtl) b.Append(Lrm); continue; }
                bool sep = rtl && "\\/|=;:,\"".IndexOf(c) >= 0;
                if (sep) b.Append(Lrm);
                b.Append(c);
                if (sep) b.Append(Lrm);
            }
            return b.ToString();
        }

        public static string Unmark(string shown) { return shown.Replace("\u200E", ""); }
    }

    public class Row : INotifyPropertyChanged
    {
        public string File, Artifact;
        public int Number;
        public string[] Header, Cells;
        public string Text;
        string[] view;
        public string[] View { get { return view ?? Cells; } set { view = value; } }
        bool marked;
        public bool Marked { get { return marked; } set { marked = value; var h = PropertyChanged; if (h != null) h(this, new PropertyChangedEventArgs("Mark")); } }
        public string Mark { get { return marked ? "\u2605" : "\u2606"; } }
        public event PropertyChangedEventHandler PropertyChanged;

        public static bool TryTime(string s, out DateTime t)
        {
            t = default(DateTime);
            return s != null && s.Length >= 19 && DateTime.TryParseExact(s.Substring(0, 19), "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t);
        }

        public int TimeColumn()
        {
            DateTime t;
            for (int i = 0; i < Header.Length; i++) if (Header[i].EndsWith("UTC", StringComparison.OrdinalIgnoreCase) && TryTime(Cells[i], out t)) return i;
            return -1;
        }

        public string Describe()
        {
            if (Text != null) return Text;
            int w = Header.Max(h => h.Length);
            return string.Join("\r\n", Header.Select((h, i) => h.PadRight(w) + " : " + Cells[i]));
        }

        public string Summary()
        {
            DateTime t;
            string s = string.Join(" | ", Cells.Where(c => c != "" && !TryTime(c, out t)).Take(4));
            return s.Length > 250 ? s.Substring(0, 250) + "..." : s;
        }
    }

    public class CsvPage
    {
        public string[] Header = new string[0];
        public List<Row> Rows = new List<Row>();
        public int Total, Matched, Files;
        public List<string> Problems = new List<string>();
    }

    public static class Csv
    {
        public static char Delimiter(string first)
        {
            char best = ','; int n = -1;
            foreach (char d in new[] { ',', ';', '\t' }) { int c = first.Count(x => x == d); if (c > n) { best = d; n = c; } }
            return best;
        }

        public static string[] Scan(string path, string artifact, string query, CancellationToken stop, ref int total, Action<Row, int> hit)
        {
            char d;
            using (var r = Open(path)) d = Delimiter(r.ReadLine() ?? "");
            using (var r = Open(path))
            {
                string[] header = Next(r, d), c;
                if (header == null) return new string[0];
                int number = 0;
                while ((c = Next(r, d)) != null)
                {
                    if ((total & 1023) == 0) stop.ThrowIfCancellationRequested();
                    if (c.Length == 1 && c[0] == "") continue;
                    total++; number++;
                    int m = string.IsNullOrEmpty(query) ? -1 : Array.FindIndex(c, x => x.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0);
                    if (m < 0 && !string.IsNullOrEmpty(query)) continue;
                    if (c.Length != header.Length) { int k = c.Length; Array.Resize(ref c, header.Length); for (; k < c.Length; k++) c[k] = ""; m = Math.Min(m, header.Length - 1); }
                    hit(new Row { File = path, Artifact = artifact, Number = number, Header = header, Cells = c }, m);
                }
                return header;
            }
        }

        static StreamReader Open(string path) { return new StreamReader(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 16), Encoding.UTF8, true); }

        public static CsvPage Load(string path, string artifact, string query, int cap, CancellationToken stop)
        {
            var p = new CsvPage { Files = 1 };
            p.Header = Scan(path, artifact, query, stop, ref p.Total, (r, m) => { p.Matched++; if (p.Rows.Count < cap) p.Rows.Add(r); });
            return p;
        }

        public static CsvPage SearchAll(IEnumerable<KeyValuePair<string, string>> files, string query, int capPerFile, CancellationToken stop)
        {
            var p = new CsvPage { Header = new[] { "Artifact", "Time (UTC)", "Found in", "Value", "Row" } };
            foreach (var f in files)
            {
                int kept = 0, before = p.Matched;
                try
                {
                    Scan(f.Key, f.Value, query, stop, ref p.Total, (r, m) => {
                        p.Matched++;
                        if (kept++ >= capPerFile) return;
                        int t = r.TimeColumn();
                        r.View = new[] { r.Artifact, t < 0 ? "" : r.Cells[t], r.Header[m], r.Cells[m], r.Number.ToString(CultureInfo.InvariantCulture) };
                        p.Rows.Add(r);
                    });
                }
                catch (IOException ex) { p.Problems.Add(f.Value + ": " + ex.Message); }
                catch (UnauthorizedAccessException ex) { p.Problems.Add(f.Value + ": " + ex.Message); }
                if (p.Matched > before) p.Files++;
            }
            return p;
        }

        static string[] Next(TextReader r, char d)
        {
            if (r.Peek() < 0) return null;
            var cells = new List<string>(); var sb = new StringBuilder(); bool q = false;
            while (true)
            {
                int i = r.Read();
                if (i < 0) break;
                char c = (char)i;
                if (q) { if (c != '"') sb.Append(c); else if (r.Peek() == '"') { sb.Append('"'); r.Read(); } else q = false; }
                else if (c == '"' && sb.Length == 0) q = true;
                else if (c == d) { cells.Add(sb.ToString()); sb.Length = 0; }
                else if (c == '\n') break;
                else if (c != '\r') sb.Append(c);
            }
            cells.Add(sb.ToString());
            return cells.ToArray();
        }

        public static string Line(IEnumerable<string> cells) { return string.Join(",", cells.Select(c => "\"" + (c ?? "").Replace("\"", "\"\"") + "\"")); }

        public static int Compare(string a, string b)
        {
            double x, y;
            bool nx = double.TryParse(a, NumberStyles.Float, CultureInfo.InvariantCulture, out x), ny = double.TryParse(b, NumberStyles.Float, CultureInfo.InvariantCulture, out y);
            if (nx && ny) return x.CompareTo(y);
            if (nx != ny) return nx ? -1 : 1;
            return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
        }
    }

    public class SavedSearch
    {
        public string Name, Query;
        public static readonly SavedSearch[] All = {
            new SavedSearch { Name = "Programs in Temp folders", Query = "\\Temp\\" },
            new SavedSearch { Name = "Programs in Downloads", Query = "\\Downloads\\" },
            new SavedSearch { Name = "Encoded PowerShell (-enc)", Query = "-enc" },
            new SavedSearch { Name = "Remote Desktop logons (type 10)", Query = "LogonType=10" },
            new SavedSearch { Name = "Failed logons", Query = "Logon failed" },
            new SavedSearch { Name = "Cleared logs", Query = "log cleared" },
            new SavedSearch { Name = "New services", Query = "Service installed" },
            new SavedSearch { Name = "New scheduled tasks", Query = "Sched task created" },
            new SavedSearch { Name = "New user accounts", Query = "User created" },
            new SavedSearch { Name = "Unsigned files", Query = "NotSigned" },
            new SavedSearch { Name = "Defender protection turned off", Query = "realtime OFF" },
            new SavedSearch { Name = "Defender detections", Query = "Defender: detected" }
        };
    }

    public class Timeline
    {
        public const string FileName = "00_Timeline.csv";
        public List<Row> Rows = new List<Row>();
        public List<DateTime> Times = new List<DateTime>();
        public string[] Header = new string[0];
        public int Total, Undated;
        public DateTime Min, Max;
        int source = -1;

        public static Timeline Load(string path, int cap, CancellationToken stop)
        {
            var t = new Timeline(); int time = -1;
            t.Header = Csv.Scan(path, "Timeline", "", stop, ref t.Total, (r, m) => {
                if (time < 0) { time = Math.Max(0, Array.IndexOf(r.Header, "TimestampUTC")); t.source = Array.IndexOf(r.Header, "Source"); }
                DateTime d;
                if (!Row.TryTime(r.Cells[time], out d)) { t.Undated++; return; }
                if (t.Rows.Count >= cap) return;
                t.Rows.Add(r); t.Times.Add(d);
            });
            if (t.Rows.Count > 0) { t.Min = t.Times.Min(); t.Max = t.Times.Max(); }
            return t;
        }

        public string Source(Row r) { return source < 0 ? "" : r.Cells[source]; }

        public IEnumerable<KeyValuePair<string, int>> Sources() { return Rows.GroupBy(Source).OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase).Select(g => new KeyValuePair<string, int>(g.Key, g.Count())); }

        public DateTime LastPlausible(DateTime collected)
        {
            DateTime best = DateTime.MinValue, limit = collected.AddDays(1);
            foreach (DateTime d in Times) if (d <= limit && d > best) best = d;
            return best == DateTime.MinValue ? Max : best;
        }

        public List<Row> Filter(DateTime from, DateTime to, string src, string query, int[] bins)
        {
            var hits = new List<KeyValuePair<DateTime, Row>>();
            double span = Math.Max(1, (to - from).TotalSeconds + 1);
            for (int i = 0; i < Rows.Count; i++)
            {
                DateTime d = Times[i];
                if (d < from || d > to || (src != null && Source(Rows[i]) != src)) continue;
                if (query != "" && !Rows[i].Cells.Any(c => c.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0)) continue;
                hits.Add(new KeyValuePair<DateTime, Row>(d, Rows[i]));
                bins[Math.Min(bins.Length - 1, (int)((d - from).TotalSeconds / span * bins.Length))]++;
            }
            return hits.OrderBy(h => h.Key).Select(h => h.Value).ToList();
        }
    }

    public class Bookmark
    {
        public string Added, Artifact, File, Time, Summary, Text, Note = "";
        public int Number;
    }

    public class BookmarkStore
    {
        public const string FileName = "analyst_bookmarks.csv";
        static readonly string[] Head = { "AddedUTC", "Artifact", "File", "RowNumber", "TimeUTC", "Summary", "Note", "RowText" };
        readonly string folder;
        public readonly List<Bookmark> Items = new List<Bookmark>();
        public string Error;

        public string PathName { get { return Path.Combine(folder, FileName); } }

        public BookmarkStore(string dir)
        {
            folder = dir.TrimEnd('\\');
            if (!File.Exists(PathName)) return;
            try
            {
                int n = 0;
                Csv.Scan(PathName, "", "", CancellationToken.None, ref n, (r, m) => {
                    Func<string, string> g = h => { int i = Array.IndexOf(r.Header, h); if (i < 0) throw new InvalidDataException("column " + h + " is missing"); return r.Cells[i]; };
                    Items.Add(new Bookmark { Added = g("AddedUTC"), Artifact = g("Artifact"), File = g("File"), Number = int.Parse(g("RowNumber"), CultureInfo.InvariantCulture), Time = g("TimeUTC"), Summary = g("Summary"), Note = g("Note"), Text = g("RowText") });
                });
            }
            catch (Exception ex) { Items.Clear(); Error = "Bookmarks could not be read, so they are locked to protect the file: " + ex.Message; }
        }

        string Rel(string path) { return path.StartsWith(folder + "\\", StringComparison.OrdinalIgnoreCase) ? path.Substring(folder.Length + 1) : path; }
        public string Full(Bookmark b) { return Path.Combine(folder, b.File); }

        public Bookmark Find(Row r) { string f = Rel(r.File); return Items.FirstOrDefault(b => b.Number == r.Number && string.Equals(b.File, f, StringComparison.OrdinalIgnoreCase)); }

        public void Flag(IEnumerable<Row> rows)
        {
            var set = new HashSet<string>(Items.Select(b => b.File.ToLowerInvariant() + "|" + b.Number));
            var rel = new Dictionary<string, string>();
            foreach (Row r in rows)
            {
                string f; if (!rel.TryGetValue(r.File, out f)) rel[r.File] = f = Rel(r.File).ToLowerInvariant();
                bool on = set.Count > 0 && set.Contains(f + "|" + r.Number);
                if (on != r.Marked) r.Marked = on;
            }
        }

        public void Add(Row r)
        {
            int t = r.TimeColumn();
            var b = new Bookmark { Added = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture), Artifact = r.Artifact, File = Rel(r.File), Number = r.Number, Time = t < 0 ? "" : r.Cells[t], Summary = r.Summary(), Text = r.Describe() };
            Items.Add(b);
            try { Save(); } catch { Items.Remove(b); throw; }
        }

        public void Remove(Bookmark b)
        {
            int i = Items.IndexOf(b); if (i < 0) return;
            Items.RemoveAt(i);
            try { Save(); } catch { Items.Insert(i, b); throw; }
        }

        public void Save()
        {
            if (Error != null) throw new IOException(Error);
            string tmp = PathName + ".tmp";
            File.WriteAllLines(tmp, new[] { Csv.Line(Head) }.Concat(Items.Select(b => Csv.Line(new[] { b.Added, b.Artifact, b.File, b.Number.ToString(CultureInfo.InvariantCulture), b.Time, b.Summary, b.Note, b.Text }))), new UTF8Encoding(true));
            File.Copy(tmp, PathName, true);
            File.Delete(tmp);
        }

        public List<Row> AsRows()
        {
            return Items.OrderBy(b => b.Time, StringComparer.Ordinal).Select(b => new Row {
                File = Full(b), Artifact = b.Artifact, Number = b.Number, Marked = true, Text = b.Text,
                Header = new[] { "TimeUTC", "Artifact", "Summary", "Note" }, Cells = new[] { b.Time, b.Artifact, b.Summary, b.Note } }).ToList();
        }
    }
}
