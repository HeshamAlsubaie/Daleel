using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;

namespace DaleelGui
{
    public class ReportInput
    {
        public string Folder, Title = "", CaseNumber = "", Examiner = "", Organisation = "", Summary = "", GuiVersion = "", CoreVersion = "";
        public List<Bookmark> Bookmarks = new List<Bookmark>();
        public LeadScan Scan;
        public List<KeyValuePair<string, string>> IndicatorFiles = new List<KeyValuePair<string, string>>();
        public string SystemInfo;
    }

    public static partial class Report
    {
        const int RowsPerLead = 25;
        const string AttackCredit = "<p class=\"q\">ATT&amp;CK version " + Attack.Version + ". \u00a9 The MITRE Corporation. Reproduced and distributed with the permission of The MITRE Corporation.</p>";

        static string E(string s) { return WebUtility.HtmlEncode(s ?? ""); }

        public static string V(string s)
        {
            if (string.IsNullOrEmpty(s)) return "";
            var b = new StringBuilder(); var part = new StringBuilder();
            Action flush = () => { if (part.Length == 0) return; string p = part.ToString(); part.Length = 0; b.Append(p.Any(c => c >= '\u0590' && c <= '\u08FF' || c >= '\uFB1D' && c <= '\uFEFC') ? new string(' ', p.Length - p.TrimStart(' ').Length) + "<bdi>" + E(p.TrimStart(' ')) + "</bdi>" : E(p)); };
            foreach (char c in s)
            {
                if (c >= '\u202A' && c <= '\u202E' || c >= '\u2066' && c <= '\u2069' || c == '\u200E' || c == '\u200F' || c == '\u061C') { flush(); b.Append("<mark>[U+" + ((int)c).ToString("X4", CultureInfo.InvariantCulture) + "]</mark>"); }
                else if ("\\/|=;:,\"\n".IndexOf(c) >= 0) { flush(); b.Append(E(c.ToString())); }
                else part.Append(c);
            }
            flush();
            return b.ToString();
        }

        static string Para(string s) { return string.Join("", (s ?? "").Replace("\r\n", "\n").Split(new[] { "\n\n" }, StringSplitOptions.RemoveEmptyEntries).Select(p => "<p dir=\"auto\">" + E(p.Trim()).Replace("\n", "<br>") + "</p>")); }

        static string Table(string[] head, IEnumerable<string[]> htmlCells)
        {
            var b = new StringBuilder("<table><thead><tr>" + string.Join("", head.Select(h => "<th>" + E(h) + "</th>")) + "</tr></thead><tbody>");
            foreach (string[] r in htmlCells) b.Append("<tr>" + string.Join("", r.Select(c => "<td>" + c + "</td>")) + "</tr>");
            return b.Append("</tbody></table>").ToString();
        }

        static string List(IEnumerable<string> items) { return "<ul>" + string.Join("", items.Select(i => "<li>" + V(i) + "</li>")) + "</ul>"; }

        static string N(int n) { return n.ToString("#,0", CultureInfo.InvariantCulture); }
        static string Some(int n, string one, string many) { return N(n) + " " + (n == 1 ? one : many); }

        static string Head(string title)
        {
            return "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>" + E(title) + "</title><style>"
                + "body{font:15px/1.5 'Segoe UI',Tahoma,sans-serif;color:#17212e;background:#fff;margin:0 auto;max-width:1000px;padding:32px}h1{font-size:28px;line-height:1.2;margin:0 0 20px}h2{font-size:20px;margin:36px 0 10px;padding-bottom:6px;border-bottom:2px solid #1769dc}h3{font-size:16px;margin:22px 0 6px}"
                + "table{border-collapse:collapse;width:100%;margin:8px 0 14px;font-size:13px}th,td{border:1px solid #cfd9e6;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}th{background:#eaf1fa;overflow-wrap:normal}td:first-child{min-width:90px}pre{font:12.5px/1.5 Consolas,'Courier New',monospace;background:#f3f6fa;border:1px solid #cfd9e6;padding:10px;white-space:pre-wrap;overflow-wrap:anywhere;margin:6px 0}"
                + ".q{color:#51627a}.bad{color:#b00020;font-weight:600}.note{border-left:4px solid #1769dc;padding:4px 12px;margin:8px 0;background:#f3f6fa}mark{background:#ffe08a}@media print{body{padding:0;max-width:none;font-size:11pt}h2,h3{break-after:avoid}tr{break-inside:avoid}}</style></head><body>"
            + "<h1 dir=\"auto\">" + E(title) + "</h1>";
        }

        public static string Build(ReportInput d, HashCheck h, DateTime now, CancellationToken stop)
        {
            Func<string, string[]> lines = f => { string p = Path.Combine(d.Folder, f); return File.Exists(p) ? File.ReadAllLines(p) : new string[0]; };
            string[] record = lines("run_record.txt"), log = lines("run_log.txt");
            var accepted = d.Scan.Leads.Where(l => l.Decision == "Accepted").ToList();
            int dismissed = d.Scan.Leads.Count(l => l.Decision == "Dismissed"), open = d.Scan.Leads.Count - accepted.Count - dismissed;
            var b = new StringBuilder();
            string title = d.Title.Trim() == "" ? "Windows forensic examination" : d.Title.Trim();
            b.Append(Head(title));
            var info = new List<string[]>();
            Action<string, string> fact = (k, v) => { if (!string.IsNullOrWhiteSpace(v)) info.Add(new[] { E(k), V(v) }); };
            fact("Case number", d.CaseNumber); fact("Examiner", d.Examiner); fact("Organisation", d.Organisation);
            fact("Report created", now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC");
            foreach (string k in new[] { "Status", "Started", "Ended", "Examiner host", "Mode", "Source" })
            {
                string l = record.FirstOrDefault(x => x.StartsWith(k + " ", StringComparison.Ordinal) && x.IndexOf(" : ", StringComparison.Ordinal) > 0);
                if (l != null) fact("Collection " + (k == "Examiner host" ? "computer" : k.ToLowerInvariant()), l.Substring(l.IndexOf(" : ", StringComparison.Ordinal) + 3));
            }
            if (d.SystemInfo != null)
            {
                int n = 0;
                Csv.Scan(d.SystemInfo, "", "", stop, ref n, (r, m) => { if (r.Number == 1) foreach (string k in new[] { "ComputerName", "ProductName", "DisplayVersion", "Build", "InstallDateUTC", "TimeZone", "LastShutdownUTC" }) { int i = Array.IndexOf(r.Header, k); if (i >= 0) fact("Examined system: " + k, r.Cells[i]); } });
            }
            b.Append(Table(new[] { "Case details", "" }, info));
            b.Append("<h2>Summary and conclusions</h2>" + (d.Summary.Trim() == "" ? "<p class=\"q\">The examiner did not write a summary.</p>" : Para(d.Summary)));

            b.Append("<h2>Bookmarked evidence</h2><p class=\"q\">Rows chosen by the examiner, in time order. Times are UTC unless a column name says Local. File and row show where each item is in the collected results.</p>");
            if (d.Bookmarks.Count == 0) b.Append("<p>None.</p>");
            int c = 0;
            foreach (Bookmark m in d.Bookmarks.OrderBy(x => x.Time, StringComparer.Ordinal))
            {
                b.Append("<h3>" + (++c) + ". " + E(m.Artifact) + (m.Time == "" ? "" : ", " + E(m.Time)) + "</h3>");
                if (m.Note.Trim() != "") b.Append("<div class=\"note\" dir=\"auto\"><b>Examiner note:</b> " + E(m.Note.Trim()).Replace("\r\n", "\n").Replace("\n", "<br>") + "</div>");
                b.Append("<pre>" + V(m.Text.Replace("\r\n", "\n")) + "</pre><p class=\"q\">" + V(m.File) + ", row " + m.Number + "</p>");
            }

            b.Append("<h2>Leads accepted by the examiner</h2><p class=\"q\">These came from fixed rules and were then accepted by the examiner. A lead is an indicator, not proof.</p>");
            if (accepted.Count == 0) b.Append("<p>None.</p>");
            foreach (Lead l in accepted)
            {
                b.Append("<h3>" + E(l.Rule.Name) + " (" + l.Rule.Level.ToString().ToLowerInvariant() + " priority)</h3><p>" + E(l.Rule.Why) + "</p>" + (l.Rule.Techniques.Length == 0 ? "" : "<p>MITRE ATT&amp;CK: " + E(l.Rule.AttackText) + "</p>"));
                if (l.Reason.Trim() != "") b.Append("<div class=\"note\" dir=\"auto\"><b>Examiner reason:</b> " + E(l.Reason.Trim()).Replace("\r\n", "\n").Replace("\n", "<br>") + "</div>");
                b.Append(Table(new[] { "Time (UTC)", "Artifact", "Found in", "Value", "Row" }, l.Rows.Take(RowsPerLead).Select(r => new[] { V(r.View[1]), E(r.Artifact), E(r.View[2]), V(r.View[3]), r.View[4] })));
                if (l.Total > RowsPerLead) b.Append("<p>Showing " + RowsPerLead + " of " + N(l.Total) + " matching rows.</p>");
                b.Append("<p class=\"q\">Accepted by " + V(l.DecidedBy) + ", " + E(l.DecidedUtc) + " UTC. Rule: " + E(l.Rule.Id) + "</p>");
            }

            var tech = accepted.SelectMany(l => l.Rule.Techniques.Select(t => new { Id = Attack.Current(t), l.Rule.Name })).GroupBy(x => x.Id).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
            if (tech.Count > 0) b.Append("<h3>MITRE ATT&amp;CK techniques of the accepted leads</h3>" + Table(new[] { "Technique", "Name", "Leads" }, tech.Select(g => new[] { E(g.Key), E(Attack.Name(g.Key)), E(string.Join("; ", g.Select(x => x.Name).Distinct())) })) + AttackCredit);

            Indicators(d, b, stop);
            b.Append("<h2>Limits of this examination</h2><ul>");
            b.Append("<li>Rules raised " + Some(d.Scan.Leads.Count, "lead", "leads") + ": " + N(accepted.Count) + " accepted, " + N(dismissed) + " dismissed, " + (open > 0 ? "<span class=\"bad\">" + N(open) + " not reviewed</span>" : "0 not reviewed") + ". Only accepted leads are described above.</li>");
            b.Append("<li>A rule that found nothing does not show that the activity did not happen.</li></ul>");
            if (d.Scan.NotChecked.Count > 0) b.Append("<h3>Rules that could not be checked, because the artifact was not collected, had no data or the check was not run</h3>" + List(d.Scan.NotChecked));
            if (d.Scan.Problems.Count > 0) b.Append("<h3>Problems while checking rules</h3>" + List(d.Scan.Problems));
            var warn = log.Select(l => l.Length > 21 ? l.Substring(21) : l).Where(l => l.StartsWith("[!]", StringComparison.Ordinal) || l.StartsWith("[-]", StringComparison.Ordinal)).Distinct().ToList();
            if (warn.Count > 0) b.Append("<h3>Messages from the collection</h3>" + List(warn.Take(60)) + (warn.Count > 60 ? "<p>" + N(warn.Count - 60) + " more are in run_log.txt.</p>" : ""));
            if (log.Length == 0) b.Append("<p>No collection log was found, so collection warnings are not listed.</p>");

            b.Append("<h2>Integrity of the results</h2>");
            if (h.Source == "") b.Append("<p class=\"bad\">No hashes were saved with this collection, so the results could not be checked for changes.</p>");
            else
            {
                b.Append("<p>" + (h.Changed.Count + h.Missing.Count == 0 ? "All " + Some(h.Same, "file matches", "files match") + " the SHA-256 hashes saved when the collection finished (" + E(h.Source) + ")." : "<span class=\"bad\">The results do not fully match the hashes saved when the collection finished.</span> " + N(h.Same) + " match.") + "</p>");
                if (h.Changed.Count > 0) b.Append("<h3 class=\"bad\">Changed since collection</h3>" + List(h.Changed));
                if (h.Missing.Count > 0) b.Append("<h3 class=\"bad\">Missing</h3>" + List(h.Missing));
            }
            if (h.Unlisted.Count > 0) b.Append("<h3>Files without a saved hash</h3>" + List(h.Unlisted));
            var cited = d.Bookmarks.Select(m => m.File).Concat(accepted.SelectMany(l => l.Rows).Select(r => r.File.StartsWith(d.Folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase) ? r.File.Substring(d.Folder.TrimEnd('\\').Length + 1) : r.File)).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();
            if (cited.Count > 0) b.Append("<h3>Result files cited in this report</h3>" + Table(new[] { "File", "SHA-256 now" }, cited.Select(f => { string x; return new[] { V(f), h.Files.TryGetValue(f, out x) ? x : "not available" }; })));

            b.Append("<h2>Method</h2><p>Collected with Daleel. Report made with Daleel GUI " + E(d.GuiVersion) + " (core " + E(d.CoreVersion) + ", lead rules version " + RuleSet.Version + "). The rules are fixed and work offline.</p>");
            int at = Array.FindIndex(record, x => x.StartsWith("Commands", StringComparison.Ordinal));
            if (at >= 0) b.Append("<h3>Commands that were run</h3><pre>" + V(string.Join("\n", record.Skip(at + 1).Select(x => x.Trim()))) + "</pre>");
            string core = record.FirstOrDefault(x => x.StartsWith("Core SHA-256", StringComparison.Ordinal));
            if (core != null) b.Append("<p>" + E(core.Replace("  :", ":")) + "</p>");
            b.Append("<h3>Rules that were checked</h3>" + List(d.Scan.Checked));
            return b.Append("</body></html>").ToString();
        }

        static void Indicators(ReportInput d, StringBuilder b, CancellationToken stop)
        {
            string p = Path.Combine(d.Folder, IndicatorSet.FileName);
            if (!File.Exists(p)) return;
            string text = File.ReadAllText(p); if (text.Trim() == "") return;
            IndicatorSet set = IndicatorSet.Parse(text); IocResult r = set.Check(d.IndicatorFiles, x => { }, stop);
            var found = set.Items.Where(i => i.Total > 0).OrderBy(i => i.Type).ThenBy(i => i.Value, StringComparer.Ordinal).ToList();
            b.Append("<h2>Indicator check</h2><p>" + N(found.Count) + " of " + Some(set.Items.Count, "indicator was", "indicators were") + " found in " + Some(r.Rows, "row", "rows") + " of " + Some(r.Files, "artifact", "artifacts") + ".</p><p class=\"q\">" + E(set.Describe()) + ". List: " + IndicatorSet.FileName + ", SHA-256 " + Integrity.HashFile(p) + ". Checked offline. A match shows that the text appears in the results, not that it was harmful. No match does not show that the item was never present.</p>");
            foreach (Indicator i in found.Take(100))
            {
                b.Append("<h3>" + V(i.Value) + " (" + E(i.Name) + ", " + Some(i.Total, "row", "rows") + ")</h3>");
                b.Append(Table(new[] { "Time (UTC)", "Artifact", "Found in", "Value", "Row" }, r.Hits.Where(h => h.Indicator == i).Take(10).Select(h => new[] { V(h.Row.View[3]), E(h.Row.Artifact), E(h.Row.View[4]), V(h.Row.View[5]), h.Row.View[6] })));
                if (i.Total > 10) b.Append("<p>Showing 10 of " + N(i.Total) + " matching rows.</p>");
            }
            if (found.Count > 100) b.Append("<p>" + N(found.Count - 100) + " more indicators were found and are not listed here.</p>");
            if (set.Items.Any(i => i.Type == IocType.MD5)) b.Append("<p>MD5 hashes cannot be expected to match, because Daleel records SHA-1 and SHA-256 only.</p>");
            if (set.Unused.Count > 0) b.Append("<h3>Lines of the list that were not used</h3>" + List(set.Unused.Take(50)) + (set.Unused.Count > 50 ? "<p>" + N(set.Unused.Count - 50) + " more.</p>" : ""));
            if (r.Problems.Count > 0) b.Append("<h3>Artifacts that could not be searched</h3>" + List(r.Problems));
        }

        public static string Save(string folder, string html, DateTime now, string prefix = "Daleel_Report_")
        {
            string p = Path.Combine(folder, prefix + now.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture)), f = p + ".html";
            for (int i = 2; File.Exists(f); i++) f = p + "_" + i + ".html";
            using (var w = new StreamWriter(new FileStream(f, FileMode.CreateNew), new UTF8Encoding(false))) w.Write(html);
            File.WriteAllText(f + ".sha256.txt", Integrity.HashFile(f) + "  " + Path.GetFileName(f) + "\r\n", new UTF8Encoding(false));
            return f;
        }
    }
}
