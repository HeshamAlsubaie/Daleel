using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DaleelGui
{
    public enum IocType { SHA256, SHA1, MD5, IPv4, IPv6, Domain, URL, FileName, Path }

    public class Indicator
    {
        public string Value;
        public IocType Type;
        public int Total;
        public string Name { get { return Type == IocType.FileName ? "File name" : Type.ToString(); } }
    }

    public class IocHit { public Indicator Indicator; public Row Row; }

    public class IocResult
    {
        public List<IocHit> Hits = new List<IocHit>();
        public int Rows, Files;
        public List<string> Problems = new List<string>();
    }

    public class IndicatorSet
    {
        public const string FileName = "analyst_indicators.txt";
        public const int PerIndicator = 200, Max = 200000;
        public readonly List<Indicator> Items = new List<Indicator>();
        public readonly List<string> Unused = new List<string>();
        readonly Dictionary<string, Indicator> hashes = new Dictionary<string, Indicator>(), all = new Dictionary<string, Indicator>();

        static readonly Regex Hex = new Regex("^[0-9a-f]+$"), Ip4 = new Regex(@"^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})(:[0-9]{1,5})?$"),
            Host = new Regex(@"^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+([a-z]{2,}|xn--[a-z0-9-]+)$"), Name = new Regex(@"^[^\\/:*?""<>|]+\.[^\\/:*?""<>|. ]{1,12}$");
        static readonly HashSet<string> FileEnds = new HashSet<string>(("exe dll sys scr pif cpl ocx drv msi msp ps1 psm1 psd1 bat cmd vbs vbe js jse wsf wsh hta lnk inf reg jar py rb sh pl php asp aspx jsp doc docm docx dot dotm xls xlsm xlsx xlsb ppt pptm pptx rtf pdf txt log csv xml json ini cfg conf dat db tmp bin bak "
            + "zip rar 7z gz tar cab iso img vhd vhdx one chm htm html jpg jpeg png gif bmp ico mp3 mp4 pf evtx etl dmp key pem ovpn rdp job url theme sqlite kdbx").Split(' '));

        static string Plain(string s)
        {
            s = s.Trim().Trim('"', '\'', '`', '\uFEFF').Trim();
            s = Regex.Replace(s, @"\[(\.|dot)\]|\((\.|dot)\)|\{(\.|dot)\}", ".", RegexOptions.IgnoreCase).Replace("[:]", ":").Replace("[://]", "://").Replace("[/]", "/");
            s = Regex.Replace(s, @"^h(xx|\*\*|tt)p(s?)(:|\[:\])", "http$2:", RegexOptions.IgnoreCase);
            return s.ToLowerInvariant();
        }

        public static Indicator Read(string text, out string why)
        {
            why = "not recognised"; string s = Plain(text);
            Match k = Regex.Match(s, @"^(file|filename|name|domain|hostname|ip|url|md5|sha1|sha256|path)\s*[:=]\s*(?![\\/]{2})(.+)$");
            string kind = k.Success ? k.Groups[1].Value : ""; if (k.Success) s = k.Groups[2].Value.Trim().Trim('"');
            Func<IocType, string, Indicator> make = (t, v) => new Indicator { Type = t, Value = v };
            if (s == "") { why = "empty"; return null; }
            if (kind.StartsWith("file", StringComparison.Ordinal) || kind == "name") { if (s.IndexOf('\\') < 0 && s.Length > 2 && s.IndexOfAny(new[] { '*', '?' }) < 0) return make(IocType.FileName, s); }
            if (Hex.IsMatch(s))
            {
                if (s.Length == 64) return make(IocType.SHA256, s);
                if (s.Length == 40) return make(IocType.SHA1, s);
                if (s.Length == 32) return make(IocType.MD5, s);
                if (s.Length == 128 || s.Length == 96) { why = "this hash type is not in the results"; return null; }
                if (s.Length > 20) { why = "wrong length for a hash"; return null; }
            }
            if (Regex.IsMatch(s, @"^[a-z][a-z0-9+.-]*://"))
            {
                string u = s.TrimEnd('/'); if (u.IndexOf("://", StringComparison.Ordinal) + 4 > u.Length) return null;
                return make(IocType.URL, u);
            }
            if (Regex.IsMatch(s, @"^[0-9a-f.:]+/\d{1,3}$")) { why = "address ranges are not supported"; return null; }
            Match m = Ip4.Match(s);
            if (m.Success)
            {
                int[] n = Enumerable.Range(1, 4).Select(i => int.Parse(m.Groups[i].Value, CultureInfo.InvariantCulture)).ToArray();
                if (n.Any(x => x > 255)) { why = "not a valid IP address"; return null; }
                return make(IocType.IPv4, string.Join(".", n));
            }
            IPAddress a;
            if (s.Count(c => c == ':') >= 2 && s.IndexOf('\\') < 0 && IPAddress.TryParse(s.Trim('[', ']'), out a)) return make(IocType.IPv6, a.ToString().ToLowerInvariant());
            if (s.IndexOf('\\') >= 0) return FromPath(s, out why);
            if (s.IndexOf('*') >= 0 || s.IndexOf('?') >= 0) { why = "wildcards are not supported"; return null; }
            string host = s.TrimEnd('.'); string end = host.Substring(host.LastIndexOf('.') + 1);
            if (Host.IsMatch(host) && (kind == "domain" || kind == "hostname" || !FileEnds.Contains(end))) return make(IocType.Domain, host.StartsWith("www.", StringComparison.Ordinal) && host.Count(c => c == '.') > 1 ? host.Substring(4) : host);
            if (host.IndexOf('/') > 0 && Host.IsMatch(host.Substring(0, host.IndexOf('/')))) return make(IocType.URL, "://" + host.TrimEnd('/'));
            if (Name.IsMatch(s) && s.IndexOf('@') < 0) return make(IocType.FileName, s);
            return null;
        }

        static Indicator FromPath(string s, out string why)
        {
            why = "not a file path";
            if (s.IndexOf('*') >= 0 || s.IndexOf('?') >= 0) { why = "wildcards are not supported"; return null; }
            foreach (string[] v in new[] { new[] { "%systemroot%", "\\windows" }, new[] { "%windir%", "\\windows" }, new[] { "%programdata%", "\\programdata" }, new[] { "%allusersprofile%", "\\programdata" }, new[] { "%localappdata%", "\\appdata\\local" }, new[] { "%appdata%", "\\appdata\\roaming" }, new[] { "%temp%", "\\temp" }, new[] { "%tmp%", "\\temp" }, new[] { "%public%", "\\users\\public" }, new[] { "%systemdrive%", "" }, new[] { "%userprofile%", "" } })
                if (s.StartsWith(v[0], StringComparison.Ordinal)) { s = v[1] + s.Substring(v[0].Length); break; }
            if (s.IndexOf('%') >= 0) { why = "unknown variable in the path"; return null; }
            if (s.Length > 2 && s[1] == ':') s = s.Substring(2);
            s = s.TrimEnd('\\'); if (!s.StartsWith("\\", StringComparison.Ordinal)) s = "\\" + s;
            if (s.Length < 4) return null;
            return new Indicator { Type = IocType.Path, Value = s };
        }

        public static IndicatorSet Parse(string text)
        {
            var r = new IndicatorSet(); int n = 0;
            foreach (string raw in (text ?? "").Replace("\r\n", "\n").Split('\n'))
            {
                n++; string line = raw.Trim(); if (line == "" || line[0] == '#' || line.StartsWith("//", StringComparison.Ordinal)) continue;
                string why; Indicator one = Read(line, out why); var found = new List<Indicator>();
                bool table = line.IndexOfAny(new[] { ',', ';', '\t', '|' }) >= 0;
                if (one != null && (!table || one.Type != IocType.FileName && one.Type != IocType.Path)) found.Add(one);
                else if (table) foreach (string cell in line.Split(',', ';', '\t', '|')) { string w; Indicator x = Read(cell, out w); if (x != null) found.Add(x); }
                if (found.Count == 0) { r.Unused.Add("Line " + n + ": " + (line.Length > 80 ? line.Substring(0, 80) + "..." : line) + " (" + why + ")"); continue; }
                foreach (Indicator x in found) r.Add(x);
            }
            r.Build();
            return r;
        }

        void Add(Indicator i)
        {
            string key = (i.Type <= IocType.MD5 ? "" : i.Type + "|") + i.Value;
            if (all.ContainsKey(key)) return;
            if (Items.Count >= Max) { if (Items.Count == Max && !full) { full = true; Unused.Add("Only the first " + Max.ToString("#,0", CultureInfo.InvariantCulture) + " indicators are used"); } return; }
            all[key] = i; Items.Add(i); if (i.Type <= IocType.MD5) hashes[i.Value] = i;
        }
        bool full;

        readonly Dictionary<long, int> next = new Dictionary<long, int>();
        readonly List<int> fail = new List<int> { 0 }, link = new List<int> { 0 }; readonly List<List<Indicator>> ends = new List<List<Indicator>> { null };

        int Go(int s, char c) { int t; return next.TryGetValue((long)s << 16 | c, out t) ? t : -1; }

        void Build()
        {
            var level = new List<int[]>();
            foreach (Indicator i in Items.Where(x => x.Type > IocType.MD5))
            {
                int s = 0;
                foreach (char c in i.Value)
                {
                    int t = Go(s, c);
                    if (t < 0) { t = fail.Count; fail.Add(0); link.Add(0); ends.Add(null); next[(long)s << 16 | c] = t; level.Add(new[] { s, c, t }); }
                    s = t;
                }
                (ends[s] ?? (ends[s] = new List<Indicator>())).Add(i);
            }
            var kids = level.ToLookup(e => e[0]); var todo = new Queue<int>(); todo.Enqueue(0);
            while (todo.Count > 0)
            {
                int p = todo.Dequeue();
                foreach (int[] e in kids[p])
                {
                    int f = p == 0 ? 0 : fail[p], t = 0;
                    if (p != 0) { while ((t = Go(f, (char)e[1])) < 0 && f != 0) f = fail[f]; if (t < 0) t = 0; }
                    fail[e[2]] = t; link[e[2]] = ends[t] != null ? t : link[t]; todo.Enqueue(e[2]);
                }
            }
        }

        static bool Word(char c) { return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c > 127; }
        static bool Digit(char c) { return c >= '0' && c <= '9'; }

        static bool Whole(string s, int a, int b, IocType t)
        {
            char p = a > 0 ? s[a - 1] : ' ', p2 = a > 1 ? s[a - 2] : ' ', n = b < s.Length ? s[b] : ' ', n2 = b + 1 < s.Length ? s[b + 1] : ' ';
            switch (t)
            {
                case IocType.IPv4: return !Word(p) && !(p == '.' && Digit(p2)) && !Word(n) && !(n == '.' && Digit(n2));
                case IocType.IPv6: return !Word(p) && p != ':' && !Word(n) && n != ':' && !(n == '.' && Digit(n2));
                case IocType.Domain: return !Word(p) && !Word(n) && !(n == '.' && Word(n2));
                case IocType.URL: return (s[a] == ':' || !Word(p)) && !Word(n) && n != '%' && n != '~' && !(n == '.' && Word(n2));
                default:
                    if (t == IocType.FileName && (Word(p) || p == '.')) return false;
                    if (n == '-' && Regex.IsMatch(s.Substring(b), @"^-[0-9a-f]{8}\.pf")) return true;
                    return !Word(n) && !(n == '.' && Word(n2));
            }
        }

        public void Match(string cell, HashSet<Indicator> hits)
        {
            if (cell.Length < 3) return;
            string s = cell.ToLowerInvariant();
            if (hashes.Count > 0 && s.Length >= 32)
                for (int i = 0, from = -1; i <= s.Length; i++)
                {
                    char c = i < s.Length ? s[i] : ' ';
                    if (c >= '0' && c <= '9' || c >= 'a' && c <= 'f') { if (from < 0) from = i; continue; }
                    Indicator h; int n = i - from;
                    if (from >= 0 && (n == 32 || n == 40 || n == 64) && !(from > 0 && Word(s[from - 1])) && !Word(c) && hashes.TryGetValue(s.Substring(from, n), out h)) hits.Add(h);
                    from = -1;
                }
            if (next.Count == 0) return;
            int st = 0;
            for (int i = 0; i < s.Length; i++)
            {
                int t; while ((t = Go(st, s[i])) < 0 && st != 0) st = fail[st];
                st = t < 0 ? 0 : t;
                for (int e = ends[st] != null ? st : link[st]; e != 0; e = link[e])
                    foreach (Indicator x in ends[e]) if (!hits.Contains(x) && Whole(s, i + 1 - x.Value.Length, i + 1, x.Type)) hits.Add(x);
            }
        }

        public IocResult Check(IEnumerable<KeyValuePair<string, string>> files, Action<string> progress, CancellationToken stop)
        {
            var r = new IocResult(); foreach (Indicator i in Items) i.Total = 0;
            var cell = new HashSet<Indicator>(); var seen = new HashSet<Indicator>();
            foreach (var f in files)
            {
                progress(f.Value);
                try
                {
                    Csv.Scan(f.Key, f.Value, "", stop, ref r.Rows, (row, none) => {
                        seen.Clear();
                        for (int c = 0; c < row.Cells.Length; c++)
                        {
                            cell.Clear(); Match(row.Cells[c], cell);
                            foreach (Indicator i in cell)
                            {
                                if (!seen.Add(i) || i.Total++ >= PerIndicator) continue;
                                int t = row.TimeColumn();
                                r.Hits.Add(new IocHit { Indicator = i, Row = new Row { File = row.File, Artifact = row.Artifact, Number = row.Number, Header = row.Header, Cells = row.Cells,
                                    View = new[] { i.Value, i.Name, row.Artifact, t < 0 ? "" : row.Cells[t], row.Header[c], row.Cells[c], row.Number.ToString(CultureInfo.InvariantCulture) } } });
                            }
                        }
                    });
                    r.Files++;
                }
                catch (IOException ex) { r.Problems.Add(f.Value + ": " + ex.Message); }
                catch (UnauthorizedAccessException ex) { r.Problems.Add(f.Value + ": " + ex.Message); }
            }
            return r;
        }

        public string Describe() { return string.Join(", ", Items.GroupBy(i => i.Type).OrderBy(g => g.Key).Select(g => g.First().Name + ": " + g.Count().ToString("#,0", CultureInfo.InvariantCulture))); }
    }
}
