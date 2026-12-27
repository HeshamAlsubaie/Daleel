using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace DaleelGui
{
    public static class Detect
    {
        public const string SigmaFolder = "Sigma", SigmaCsv = "Sigma.csv", SigmaInfo = "sigma_run.txt", YaraFolder = "YARA", YaraCsv = "YARA.csv", YaraInfo = "yara_run.txt";
        public static readonly string[] SigmaHead = { "TimeUTC", "Level", "Rule", "RuleId", "Attack", "Log", "EventId", "RecordId", "Computer", "Details", "Description", "FalsePositives", "Status", "Author", "RuleFile", "SourceFile" };
        public static readonly string[] YaraHead = { "Rule", "Tags", "Description", "File", "Size", "SHA256", "Strings", "RuleFile" };
        const int PerRule = 1000, MostRows = 200000, MostFiles = 100000; const long MaxFile = 200L << 20;

        static string N(long n) { return n.ToString("#,0", CultureInfo.InvariantCulture); }
        static string Some(long n, string one, string many) { return N(n) + " " + (n == 1 ? one : many); }
        static string Utc(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }

        public static List<string> Below(string folder, string pattern, List<string> problems, CancellationToken stop)
        {
            var r = new List<string>(); var todo = new Stack<string>(); todo.Push(folder);
            while (todo.Count > 0)
            {
                stop.ThrowIfCancellationRequested(); string d = todo.Pop();
                try
                {
                    r.AddRange(Directory.GetFiles(d, pattern));
                    foreach (string x in Directory.GetDirectories(d)) if ((File.GetAttributes(x) & FileAttributes.ReparsePoint) == 0) todo.Push(x);
                }
                catch (IOException ex) { problems.Add(d + ": " + ex.Message); }
                catch (UnauthorizedAccessException ex) { problems.Add(d + ": " + ex.Message); }
            }
            return r.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
        }

        static void Write(string path, IEnumerable<string> lines)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)); string tmp = path + ".tmp";
            File.WriteAllLines(tmp, lines, new UTF8Encoding(true)); File.Copy(tmp, path, true); File.Delete(tmp);
        }

        static readonly Regex Part = new Regex(@"(?:^| \| )([A-Za-z_][\w \-.]{0,60})=", RegexOptions.CultureInvariant);
        static string Short(string log) { return log.Replace("Microsoft-Windows-", "").Replace("/Operational", ""); }

        public static void FromTable(string csv, IEnumerable<string> logs, CancellationToken stop, Action<LogEvent> hit)
        {
            var full = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); foreach (string l in logs) full[Short(l)] = l;
            int[] c = null; int total = 0;
            Csv.Scan(csv, "", "", stop, ref total, (r, m) => {
                if (c == null)
                {
                    c = "TimeUTC,Log,EventId,Provider,Details,RecordId,Computer".Split(',').Select(x => Array.IndexOf(r.Header, x)).ToArray();
                    if (c.Any(x => x < 0)) throw new InvalidDataException("EventLogs.csv does not have the expected columns");
                }
                int id; long rec; string log; if (!int.TryParse(r.Cells[c[2]], out id)) return;
                long.TryParse(r.Cells[c[5]], out rec);
                var e = new LogEvent { Channel = full.TryGetValue(r.Cells[c[1]], out log) ? log : r.Cells[c[1]], Id = id, Record = rec, TimeUtc = r.Cells[c[0]], Provider = r.Cells[c[3]], Computer = r.Cells[c[6]], Whole = false, File = csv, Row = r.Number };
                string d = r.Cells[c[4]]; var p = Part.Matches(d);
                for (int i = 0; i < p.Count; i++) { int s = p[i].Index + p[i].Length, n = (i + 1 < p.Count ? p[i + 1].Index : d.Length) - s; e.Set(p[i].Groups[1].Value, d.Substring(s, n)); }
                hit(e);
            });
        }

        public static string Sigma(string folder, string rules, string logs, string table, Action<string> progress, CancellationToken stop)
        {
            DateTime began = DateTime.UtcNow; var problems = new List<string>();
            progress("Reading the rules...");
            SigmaSet set = SigmaSet.Load(rules, stop);
            if (set.Rules.Count == 0) throw new InvalidDataException("No usable Sigma rules for Windows were found in this folder" + (set.NotUsed.Count > 0 ? ". First problem: " + set.NotUsed[0].File + ", " + set.NotUsed[0].Problem : set.Files == 0 ? ". It has no .yml files" : ""));
            string where = logs ?? Path.Combine(folder, RawCopier.Folder);
            List<string> files = Directory.Exists(where) ? Below(where, "*.evtx", problems, stop) : new List<string>();
            if (logs != null && files.Count == 0) throw new InvalidDataException("The chosen folder has no .evtx files");
            bool whole = files.Count > 0;
            if (!whole && table == null) throw new InvalidDataException("This collection has no event logs. Collect the Event Logs module, or choose a folder with .evtx files");
            var rows = new List<KeyValuePair<int, string[]>>(); long events = 0, skipped = 0; int read = 0; var full = new HashSet<SigmaRule>(); bool capped = false; string source = "";
            Action<SigmaRule, LogEvent> hit = (r, e) => {
                if (r.Matches > PerRule) { full.Add(r); return; }
                if (rows.Count >= MostRows) { capped = true; return; }
                string details = string.Join(" | ", e.Order.Where(k => e.Fields[k] != "" && !k.StartsWith("Execution_", StringComparison.Ordinal) && k != "Level").OrderBy(k => k == "Security_UserID" || k == "UtcTime" || k == "ProcessGuid" ? 1 : 0).Select(k => k + "=" + (e.Fields[k].Length > 2000 ? e.Fields[k].Substring(0, 2000) + "..." : e.Fields[k])));
                rows.Add(new KeyValuePair<int, string[]>(r.LevelOrder, new[] { e.TimeUtc ?? "", r.Level, r.Title, r.Id, Attack.Labels(r.Attack), Short(e.Channel), e.Id.ToString(CultureInfo.InvariantCulture), e.Record.ToString(CultureInfo.InvariantCulture), e.Computer, details, r.Description, r.FalsePositives, r.Status, r.Author, r.File, source }));
            };
            Action<LogEvent> check = e => { if ((++events & 255) == 0) stop.ThrowIfCancellationRequested(); set.Check(e, hit); };
            if (whole)
                foreach (string f in files)
                {
                    stop.ThrowIfCancellationRequested(); progress(Path.GetFileName(f) + " (" + (++read) + " of " + files.Count + ")");
                    source = Rel(folder, f); var log = new EvtxFile();
                    try { log.Read(f, stop, check); }
                    catch (InvalidDataException ex) { problems.Add(source + ": " + ex.Message); }
                    catch (IOException ex) { problems.Add(source + ": " + ex.Message); }
                    catch (UnauthorizedAccessException ex) { problems.Add(source + ": " + ex.Message); }
                    if (log.Skipped > 0) { skipped += log.Skipped; problems.Add(source + ": " + Some(log.Skipped, "damaged part was", "damaged parts were") + " skipped"); }
                }
            else { progress("EventLogs.csv"); source = Rel(folder, table); FromTable(table, set.Rules.SelectMany(r => r.Channels).Distinct(), stop, check); }

            var matched = set.Rules.Where(r => r.Matches > 0).OrderBy(r => r.LevelOrder).ThenByDescending(r => r.Matches).ToList();
            var stopped = set.Rules.Where(r => r.Problem != null).ToList();
            var unsure = set.Rules.Where(r => r.Unsure > 0 && r.Matches == 0).ToList(); int unseen = set.Rules.Count(r => !r.Seen);
            string dir = Path.Combine(folder, SigmaFolder);
            Write(Path.Combine(dir, SigmaCsv), new[] { Csv.Line(SigmaHead) }.Concat(rows.OrderBy(r => r.Key).ThenBy(r => r.Value[0], StringComparer.Ordinal).Select(r => Csv.Line(r.Value))));
            string line = Some(matched.Count, "rule", "rules") + " matched " + Some(matched.Sum(r => (long)r.Matches), "event", "events") + ". Checked " + Some(set.Rules.Count - unseen, "rule", "rules") + " against " + Some(events, "event", "events") + (whole ? " in " + Some(files.Count, "log file", "log files") : " in the event table") + ".";
            var t = new List<string> { "Sigma check", "", "Result        : " + line, "Started       : " + Utc(began) + " UTC", "Ended         : " + Utc(DateTime.UtcNow) + " UTC", "Rules folder  : " + rules, "Rules SHA-256 : " + set.Hash + " (all rule files together)", "Events from   : " + (whole ? where : table), "" };
            if (!whole) t.AddRange(new[] { "LIMITED CHECK: only the event table was available. It holds part of the events and part of their fields.", "Collect again with \"Also keep copies of the original files\", or choose a folder with .evtx files, for a full check.", "Rules that may match, but could not be decided for lack of fields: " + N(unsure.Count), "" });
            t.Add("A rule that did not match does not show that the activity did not happen."); t.Add("");
            if (unseen > 0) t.Add("Rules whose events were not in these logs: " + N(unseen));
            if (set.OtherSystems > 0) t.Add("Rules for other systems, left out: " + N(set.OtherSystems));
            if (capped) t.Add("The table was cut at " + N(MostRows) + " rows.");
            foreach (SigmaRule r in full) t.Add("Only the first " + N(PerRule) + " matches are in the table: " + r.Title);
            Section(t, "MATCHED", matched.Select(r => r.Level + ", " + r.Title + ": " + Some(r.Matches, "event", "events") + " (" + r.File + ", SHA-256 " + r.Hash + ")"));
            Section(t, "RULES STOPPED", stopped.Select(r => r.Title + ": " + r.Problem));
            Section(t, "PROBLEMS WITH THE LOGS", problems);
            Section(t, "RULES NOT USED", set.NotUsed.Select(r => r.File + ": " + r.Problem));
            if (!whole) Section(t, "RULES THAT COULD NOT BE DECIDED", unsure.OrderBy(r => r.LevelOrder).Select(r => r.Level + ", " + r.Title));
            Write(Path.Combine(dir, SigmaInfo), t);
            return line + (whole ? "" : " This was a limited check, see Run details.") + (set.NotUsed.Count + stopped.Count > 0 ? " Rules not used: " + N(set.NotUsed.Count + stopped.Count) + "." : "") + (problems.Count > 0 ? " Problems: " + N(problems.Count) + "." : "");
        }

        static void Section(List<string> t, string name, IEnumerable<string> lines) { var l = lines.ToList(); if (l.Count == 0) return; t.Add(""); t.Add(name); t.AddRange(l); }
        static string Rel(string folder, string f) { string b = folder.TrimEnd('\\') + "\\"; return f.StartsWith(b, StringComparison.OrdinalIgnoreCase) ? f.Substring(b.Length) : f; }

        static string Quote(string s) { return "\"" + (s.EndsWith("\\", StringComparison.Ordinal) ? s + "." : s) + "\""; }

        static int Run(string exe, string args, string work, Action<string> line, List<string> errors, CancellationToken stop)
        {
            var utf = new UTF8Encoding(false);
            using (var p = new Process { StartInfo = new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = utf, StandardErrorEncoding = utf, WorkingDirectory = work } })
            {
                p.ErrorDataReceived += (s, e) => { if (e.Data != null && e.Data.Trim() != "") lock (errors) if (errors.Count < 5000) errors.Add(e.Data.Trim()); };
                p.Start(); p.BeginErrorReadLine();
                using (stop.Register(() => { try { p.Kill(); } catch (InvalidOperationException) { } catch (System.ComponentModel.Win32Exception) { } }))
                {
                    string l; while ((l = p.StandardOutput.ReadLine()) != null) line(l);
                    p.WaitForExit();
                }
                stop.ThrowIfCancellationRequested();
                return p.ExitCode;
            }
        }

        public class YaraHit { public string Space, Rule, Tags = "", Meta = "", File; public List<string> Strings = new List<string>(); public int Total; }

        public static YaraHit Line(string l)
        {
            Match m = Regex.Match(l, @"^(f\d+):([A-Za-z_]\w*) \[([\w,]*)\] \["); if (!m.Success) return null;
            int i = m.Length; bool q = false;
            for (; i < l.Length; i++) { if (q && l[i] == '\\') { i++; continue; } if (l[i] == '"') q = !q; else if (l[i] == ']' && !q) break; }
            if (i + 2 >= l.Length || l[i + 1] != ' ') return null;
            string meta = l.Substring(m.Length, i - m.Length); Match d = Regex.Match(meta, @"(?:^|,)(?:description|desc|info) ?=""((?:[^""\\]|\\.)*)""", RegexOptions.IgnoreCase);
            return new YaraHit { Space = m.Groups[1].Value, Rule = m.Groups[2].Value, Tags = m.Groups[3].Value.Replace(",", ", "), Meta = d.Success ? Regex.Replace(d.Groups[1].Value, @"\\([""\\])", "$1") : "", File = l.Substring(i + 2) };
        }

        public static string FindYara(string folder)
        {
            if (!Directory.Exists(folder)) return null;
            foreach (string n in Environment.Is64BitOperatingSystem ? new[] { "yara64.exe", "yara.exe", "yara32.exe" } : new[] { "yara32.exe", "yara.exe" }) { string p = Path.Combine(folder, n); if (File.Exists(p)) return p; }
            return null;
        }

        public static string Yara(string folder, string rules, string target, Action<string> progress, CancellationToken stop)
        {
            DateTime began = DateTime.UtcNow; string exe = FindYara(rules);
            if (exe == null) throw new InvalidDataException("yara64.exe is not in the rules folder. Download it from the YARA project on GitHub and put it there");
            if (!Directory.Exists(target) && !File.Exists(target)) throw new InvalidDataException("There is nothing to scan. Collect with \"Also keep copies of the original files\", or choose a folder");
            var problems = new List<string>(); string version = "";
            Run(exe, "--version", rules, l => { if (version == "") version = l.Trim(); }, new List<string>(), stop);
            var all = Below(rules, "*.*", problems, stop).Where(f => Regex.IsMatch(f, @"\.(yar|yara|yarc)$", RegexOptions.IgnoreCase)).ToList();
            var bad = new SortedDictionary<string, string>(StringComparer.OrdinalIgnoreCase); var good = new List<string>(); int done = 0;
            string empty = Path.Combine(Path.GetTempPath(), "daleel_yara_" + Guid.NewGuid().ToString("N") + ".tmp"); File.WriteAllBytes(empty, new byte[0]);
            try
            {
                Parallel.ForEach(all, new ParallelOptions { MaxDegreeOfParallelism = Math.Max(1, Math.Min(8, Environment.ProcessorCount)), CancellationToken = stop }, f => {
                    string rel = Rel(rules, f), why = null;
                    if (f.EndsWith(".yarc", StringComparison.OrdinalIgnoreCase)) why = "Compiled rules are not supported. Use the .yar file";
                    else if (rel.IndexOf('"') >= 0) why = "The file name cannot be used";
                    else
                    {
                        string text = Regex.Replace(File.ReadAllText(f), @"/\*[\s\S]*?\*/|^\s*//.*$", "", RegexOptions.Multiline);
                        if (!Regex.IsMatch(text, @"\brule\s+\w")) why = "It has no rules of its own";
                        else { var err = new List<string>(); if (Run(exe, "-w " + Quote(".\\" + rel) + " " + Quote(empty), rules, l => { }, err, stop) != 0) why = err.Count > 0 ? err[0] : "YARA did not accept it"; }
                    }
                    lock (good) { if (why == null) good.Add(rel); else bad[rel] = why; progress("Checking rule files, " + (++done) + " of " + all.Count); }
                });
            }
            catch (AggregateException ex) { stop.ThrowIfCancellationRequested(); throw ex.Flatten().InnerException; }
            finally { try { File.Delete(empty); } catch (IOException) { } }
            if (good.Count == 0) throw new InvalidDataException("No usable .yar files were found in the rules folder" + (bad.Count > 0 ? ". First problem: " + bad.First().Key + ", " + bad.First().Value : ""));
            good.Sort(StringComparer.OrdinalIgnoreCase);

            var hits = new List<YaraHit>(); var commands = new List<string>(); bool capped = false; int at = 0, pass = 0; int code = 0; var errors = new List<string>();
            while (at < good.Count)
            {
                var a = new StringBuilder("-w -e -g -m -s -r -N -z " + MaxFile.ToString(CultureInfo.InvariantCulture) + " -a 120 -p " + Math.Max(1, Math.Min(16, Environment.ProcessorCount)).ToString(CultureInfo.InvariantCulture)); int start = at;
                while (at < good.Count && (at == start || a.Length + good[at].Length < 20000)) { a.Append(" ").Append(Quote("f" + at + ":.\\" + good[at])); at++; }
                a.Append(" ").Append(Quote(target)); pass++; YaraHit last = null; int files = at;
                progress("Scanning" + (good.Count > files || pass > 1 ? ", " + N(files) + " of " + N(good.Count) + " rule files" : "") + "...");
                int x = Run(exe, a.ToString(), rules, l => {
                    YaraHit h = Line(l);
                    if (h != null) { last = null; if (hits.Count >= MostFiles) { capped = true; return; } hits.Add(last = h); if (hits.Count % 50 == 1) progress("Scanning, " + Some(hits.Count, "match", "matches") + " so far..."); }
                    else if (last != null && l.StartsWith("0x", StringComparison.Ordinal) && ++last.Total <= 5) last.Strings.Add(l.Length > 200 ? l.Substring(0, 200) + "..." : l);
                }, errors, stop);
                if (x != 0) code = x; commands.Add(Quote(exe) + " " + (a.Length > 1500 ? a.ToString(0, 1500) + "..." : a.ToString()));
            }
            if (code != 0 && errors.Count == 0) errors.Add("YARA ended with code " + code);
            progress("Hashing the matched files...");
            var facts = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);
            foreach (string f in hits.Select(h => h.File).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                stop.ThrowIfCancellationRequested();
                try { facts[f] = new[] { new FileInfo(f).Length.ToString(CultureInfo.InvariantCulture), Integrity.HashFile(f) }; }
                catch (IOException ex) { facts[f] = new[] { "", "" }; problems.Add(f + ": " + ex.Message); }
                catch (UnauthorizedAccessException ex) { facts[f] = new[] { "", "" }; problems.Add(f + ": " + ex.Message); }
            }
            string dir = Path.Combine(folder, YaraFolder);
            Write(Path.Combine(dir, YaraCsv), new[] { Csv.Line(YaraHead) }.Concat(hits.OrderBy(h => h.Rule, StringComparer.OrdinalIgnoreCase).ThenBy(h => h.File, StringComparer.OrdinalIgnoreCase).Select(h => Csv.Line(new[] { h.Rule, h.Tags, h.Meta, Rel(folder, h.File), facts[h.File][0], facts[h.File][1], string.Join(" | ", h.Strings) + (h.Total > h.Strings.Count ? " | and " + N(h.Total - h.Strings.Count) + " more" : ""), good[int.Parse(h.Space.Substring(1), CultureInfo.InvariantCulture)] }))));
            string line = Some(hits.Select(h => h.Space + h.Rule).Distinct().Count(), "rule", "rules") + " matched " + Some(facts.Count, "file", "files") + ". Used " + Some(good.Count, "rule file", "rule files") + ".";
            var t = new List<string> { "YARA scan", "", "Result        : " + line, "Started       : " + Utc(began) + " UTC", "Ended         : " + Utc(DateTime.UtcNow) + " UTC", "Scanned       : " + target, "Rules folder  : " + rules, "Program       : " + exe, "Version       : " + version, "SHA-256       : " + Integrity.HashFile(exe), "", "Files larger than " + (MaxFile >> 20) + " MB were not scanned. A file with no match is not proven clean." };
            if (capped) t.Add("The table was cut at " + N(MostFiles) + " rows.");
            Section(t, "PROBLEMS", errors.Concat(problems)); Section(t, "RULE FILES NOT USED", bad.Select(b => b.Key + ": " + b.Value));
            Section(t, "COMMANDS", commands); Section(t, "RULE FILES USED (SHA-256)", good.Select(g => Integrity.HashFile(Path.Combine(rules, g)) + "  " + g));
            Write(Path.Combine(dir, YaraInfo), t);
            return line + (bad.Count > 0 ? " Rule files not used: " + N(bad.Count) + "." : "") + (errors.Count + problems.Count > 0 ? " Problems: " + N(errors.Count + problems.Count) + "." : "");
        }

        public static string Saved(string info)
        {
            if (!File.Exists(info)) return null;
            string[] l = File.ReadLines(info).Take(5).ToArray(); string r = l.FirstOrDefault(x => x.StartsWith("Result", StringComparison.Ordinal)), e = l.FirstOrDefault(x => x.StartsWith("Ended", StringComparison.Ordinal));
            return r == null || e == null ? null : r.Substring(r.IndexOf(':') + 2) + " (" + e.Substring(e.IndexOf(':') + 2) + ")";
        }
    }
}
