using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;

namespace DaleelGui
{
    public class CaseInput
    {
        public string Folder, Title = "", CaseNumber = "", Examiner = "", Organisation = "", Summary = "", GuiVersion = "", CoreVersion = "", Indicators = "";
        public List<Machine> Machines = new List<Machine>();
        public Func<string, string> Label;
    }

    public class CaseOutcome { public string Html, File; public int Bookmarks, Accepted, Open, Changed, NoHashes, Problems; }

    public static partial class Report
    {
        const int CaseRows = 10, CaseEvents = 2000, CaseIndicators = 200;

        class Part
        {
            public Machine M; public string Name, Status = "not recorded", Core = "";
            public LeadScan Scan; public List<Bookmark> Marks = new List<Bookmark>(); public HashCheck Hash;
            public List<Lead> Yes { get { return Scan.Leads.Where(l => l.Decision == "Accepted").ToList(); } }
            public int Open { get { return Scan.Leads.Count(l => l.Decision == ""); } }
            public string Rel(string p) { return p.StartsWith(M.Folder + "\\", StringComparison.OrdinalIgnoreCase) ? p.Substring(M.Folder.Length + 1) : p; }
        }

        class Moment { public DateTime At; public string Time, Text, File; public int Row; public Part On; public List<string> Why = new List<string>(); }

        static string Note(string head, string text) { return "<div class=\"note\" dir=\"auto\"><b>" + E(head) + "</b> " + E(text.Trim()).Replace("\r\n", "\n").Replace("\n", "<br>") + "</div>"; }
        static int Computers(IEnumerable<Part> p) { return p.Select(x => x.M.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count(); }
        static string Names(IEnumerable<Part> p) { return string.Join(", ", p.Select(x => x.Name).Distinct()); }

        public static CaseOutcome BuildCase(CaseInput d, DateTime now, Action<string> progress, CancellationToken stop)
        {
            var o = new CaseOutcome(); var parts = new List<Part>(); var trouble = new List<string>();
            var use = d.Machines.Where(m => m.Problem == "").OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase).ThenBy(m => m.Collected, StringComparer.Ordinal).ToList();
            foreach (Machine m in use)
            {
                stop.ThrowIfCancellationRequested(); progress(m.Name);
                bool twin = use.Count(x => x.Name.Equals(m.Name, StringComparison.OrdinalIgnoreCase)) > 1, same = use.Count(x => Path.GetFileName(x.Folder).Equals(Path.GetFileName(m.Folder), StringComparison.OrdinalIgnoreCase)) > 1;
                var p = new Part { M = m, Name = !twin ? m.Name : m.Name + " (" + (same ? m.Folder : Path.GetFileName(m.Folder)) + ")" };
                p.Scan = RuleSet.Run(m.ByKey, d.Label, stop);
                trouble.AddRange(p.Scan.Problems.Select(x => p.Name + ": " + x));
                var decisions = new LeadStore(m.Folder);
                if (decisions.Error != null) trouble.Add(p.Name + ": " + decisions.Error + " Its accepted leads are missing from this report.");
                else trouble.AddRange(decisions.Apply(p.Scan.Leads).Select(x => p.Name + ": the evidence for the lead \"" + x + "\" changed after it was reviewed, so the earlier decision was not used."));
                var marks = new BookmarkStore(m.Folder);
                if (marks.Error != null) trouble.Add(p.Name + ": " + marks.Error + " Its bookmarks are missing from this report.");
                p.Marks = marks.Items;
                try
                {
                    string rec = Path.Combine(m.Folder, "run_record.txt");
                    foreach (string l in File.Exists(rec) ? File.ReadAllLines(rec) : new string[0])
                    {
                        int at = l.IndexOf(" : ", StringComparison.Ordinal); if (at < 0) continue;
                        if (l.StartsWith("Status ", StringComparison.Ordinal)) p.Status = l.Substring(at + 3).Trim(); else if (l.StartsWith("Core SHA-256", StringComparison.Ordinal)) p.Core = l.Substring(at + 3).Trim();
                    }
                    p.Hash = Integrity.Verify(m.Folder, stop);
                }
                catch (IOException ex) { trouble.Add(p.Name + ": the hash check could not be finished. " + ex.Message); }
                catch (UnauthorizedAccessException ex) { trouble.Add(p.Name + ": the hash check could not be finished. " + ex.Message); }
                parts.Add(p);
            }
            o.Bookmarks = parts.Sum(p => p.Marks.Count); o.Accepted = parts.Sum(p => p.Yes.Count); o.Open = parts.Sum(p => p.Open);
            o.Changed = parts.Count(p => p.Hash != null && p.Hash.Changed.Count + p.Hash.Missing.Count > 0); o.NoHashes = parts.Count(p => p.Hash == null || p.Hash.Source == "");

            string title = d.Title.Trim() == "" ? "Windows forensic examination of several computers" : d.Title.Trim();
            var b = new StringBuilder(Head(title)); var info = new List<string[]>();
            Action<string, string> fact = (k, v) => { if (!string.IsNullOrWhiteSpace(v)) info.Add(new[] { E(k), V(v) }); };
            fact("Case number", d.CaseNumber); fact("Examiner", d.Examiner); fact("Organisation", d.Organisation);
            fact("Report created", now.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC");
            fact("Covers", Some(Computers(parts), "computer", "computers") + ", " + Some(parts.Count, "collection", "collections")); fact("Case folder", d.Folder);
            b.Append(Table(new[] { "Case details", "" }, info));
            b.Append("<h2>Summary and conclusions</h2>" + (d.Summary.Trim() == "" ? "<p class=\"q\">The examiner did not write a summary.</p>" : Para(d.Summary)));

            b.Append("<h2>Computers</h2>" + Table(new[] { "Computer", "Collected (UTC)", "System", "Source", "Collection status", "Accepted leads", "Bookmarks", "Folder" },
                parts.Select(p => new[] { V(p.Name), E(p.M.Collected), V(p.M.System), V(p.M.Mode), V(p.Status), N(p.Yes.Count), N(p.Marks.Count), V(p.M.Folder.StartsWith(d.Folder + "\\", StringComparison.OrdinalIgnoreCase) ? p.M.Folder.Substring(d.Folder.Length + 1) : p.M.Folder) })));
            var skipped = d.Machines.Where(m => m.Problem != "").ToList();
            if (skipped.Count > 0) b.Append("<h3 class=\"bad\">Collections in the case that were not used</h3>" + List(skipped.Select(m => m.Folder + ": " + m.Problem)));

            CaseTimeline(parts, b);
            CaseLeads(parts, b);

            b.Append("<h2>Bookmarked evidence</h2><p class=\"q\">Rows chosen by the examiner, in time order for each computer. File and row show where each item is in that computer's results.</p>");
            if (o.Bookmarks == 0) b.Append("<p>None.</p>");
            foreach (Part p in parts.Where(x => x.Marks.Count > 0))
            {
                b.Append("<h3>" + V(p.Name) + "</h3>");
                foreach (Bookmark m in p.Marks.OrderBy(x => x.Time, StringComparer.Ordinal))
                    b.Append("<p><b>" + E(m.Artifact) + (m.Time == "" ? "" : ", " + E(m.Time)) + "</b></p>" + (m.Note.Trim() == "" ? "" : Note("Examiner note:", m.Note)) + "<pre>" + V(m.Text.Replace("\r\n", "\n")) + "</pre><p class=\"q\">" + V(m.File) + ", row " + m.Number + "</p>");
            }

            if (d.Indicators.Trim() != "") CaseIocs(d, parts, b, trouble, progress, stop);

            b.Append("<h2>Limits of this examination</h2><ul><li>Times come from each computer's own clock. Clock differences were not corrected, so the order of events on different computers can be wrong.</li>"
                + "<li>Only accepted leads and bookmarks are described. Leads that were not reviewed are counted below.</li><li>A rule that found nothing does not show that the activity did not happen.</li></ul>");
            b.Append(Table(new[] { "Computer", "Leads raised", "Accepted", "Dismissed", "Not reviewed", "Rules not checked" }, parts.Select(p => new[] { V(p.Name), N(p.Scan.Leads.Count), N(p.Yes.Count), N(p.Scan.Leads.Count(l => l.Decision == "Dismissed")), p.Open > 0 ? "<span class=\"bad\">" + N(p.Open) + "</span>" : "0", N(p.Scan.NotChecked.Count) })));
            var not = parts.SelectMany(p => p.Scan.NotChecked.Select(r => new { Rule = r, On = p })).GroupBy(x => x.Rule).ToList();
            if (not.Count > 0) b.Append("<h3>Rules that could not be checked, because the artifact was not collected, had no data or the check was not run</h3>" + Table(new[] { "Rule", "Computers" }, not.Select(g => new[] { V(g.Key), g.Count() == parts.Count ? "All" : V(Names(g.Select(x => x.On))) })));
            if (trouble.Count > 0) b.Append("<h3 class=\"bad\">Problems while making this report</h3>" + List(trouble));
            o.Problems = trouble.Count;

            b.Append("<h2>Integrity of the results</h2><p class=\"q\">The result files now, compared with the SHA-256 hashes saved when each collection finished.</p>");
            b.Append(Table(new[] { "Computer", "Match", "Changed", "Missing", "Without a saved hash", "Result" }, parts.Select(p => p.Hash == null ? new[] { V(p.Name), "", "", "", "", "<span class=\"bad\">Not checked</span>" }
                : new[] { V(p.Name), N(p.Hash.Same), N(p.Hash.Changed.Count), N(p.Hash.Missing.Count), N(p.Hash.Unlisted.Count), p.Hash.Source == "" ? "<span class=\"bad\">No hashes were saved</span>" : p.Hash.Changed.Count + p.Hash.Missing.Count > 0 ? "<span class=\"bad\">Does not fully match</span>" : "All saved hashes match" })));
            var wrong = parts.Where(p => p.Hash != null).SelectMany(p => p.Hash.Changed.Select(f => p.Name + ": changed, " + f).Concat(p.Hash.Missing.Select(f => p.Name + ": missing, " + f))).ToList();
            if (wrong.Count > 0) b.Append("<h3 class=\"bad\">Changed or missing files</h3>" + List(wrong));
            var cited = parts.SelectMany(p => p.Marks.Select(m => m.File).Concat(p.Yes.SelectMany(l => l.Rows).Select(r => p.Rel(r.File))).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .Select(f => { string x = null; if (p.Hash != null) p.Hash.Files.TryGetValue(f, out x); return new[] { V(p.Name), V(f), x ?? "not available" }; })).ToList();
            if (cited.Count > 0) b.Append("<h3>Result files cited in this report</h3>" + Table(new[] { "Computer", "File", "SHA-256 now" }, cited));

            b.Append("<h2>Method</h2><p>Collected with Daleel. Report made with Daleel GUI " + E(d.GuiVersion) + " (core " + E(d.CoreVersion) + ", lead rules version " + RuleSet.Version + "). The rules are fixed and work offline. The commands of each collection are in its run_record.txt.</p>");
            if (parts.Any(p => p.Core != "")) b.Append(Table(new[] { "Computer", "SHA-256 of the core that collected it" }, parts.Select(p => new[] { V(p.Name), p.Core == "" ? "not recorded" : E(p.Core) })));
            o.Html = b.Append("</body></html>").ToString();
            return o;
        }

        static void CaseTimeline(List<Part> parts, StringBuilder b)
        {
            var all = new Dictionary<string, Moment>(StringComparer.OrdinalIgnoreCase); int undated = 0; bool cut = false;
            Action<Part, string, string, string, int, string> add = (p, time, text, file, row, why) => {
                string k = p.M.Folder + "|" + file + "|" + row; Moment m;
                if (!all.TryGetValue(k, out m))
                {
                    DateTime t; if (!Row.TryTime(time, out t)) { undated++; return; }
                    all[k] = m = new Moment { At = t, Time = time, Text = text, File = file, Row = row, On = p };
                }
                if (!m.Why.Contains(why)) m.Why.Add(why);
            };
            foreach (Part p in parts)
            {
                foreach (Bookmark m in p.Marks) add(p, m.Time, m.Summary, m.File, m.Number, m.Note.Trim() == "" ? "Bookmark" : "Bookmark: " + m.Note.Trim());
                foreach (Lead l in p.Yes) { if (l.Total > CaseRows) cut = true; foreach (Row r in l.Rows.Take(CaseRows)) add(p, r.View[1], r.View[2] + ": " + r.View[3], p.Rel(r.File), r.Number, "Lead: " + l.Rule.Name); }
            }
            b.Append("<h2>Key events on all computers</h2><p class=\"q\">Bookmarks and accepted leads that have a time, in UTC, oldest first. Each time comes from that computer's own clock.</p>");
            if (all.Count == 0) b.Append("<p>None.</p>");
            else b.Append(Table(new[] { "Time (UTC)", "Computer", "Item", "Why it is listed", "Source" }, all.Values.OrderBy(m => m.At).ThenBy(m => m.On.Name, StringComparer.OrdinalIgnoreCase).Take(CaseEvents).Select(m => new[] { E(m.Time), V(m.On.Name), V(m.Text), string.Join("<br>", m.Why.Select(V)), V(m.File) + ", row " + m.Row })));
            if (all.Count > CaseEvents) b.Append("<p>Showing the oldest " + N(CaseEvents) + " of " + N(all.Count) + " events.</p>");
            if (cut) b.Append("<p>For leads with many rows, only the first " + CaseRows + " rows of each computer are used here.</p>");
            if (undated > 0) b.Append("<p>" + Some(undated, "item has", "items have") + " no time and " + (undated == 1 ? "is" : "are") + " only in the sections below.</p>");
            if (parts.Count > Computers(parts)) b.Append("<p>Some computers have several collections, so the same event can appear more than once.</p>");
        }

        static void CaseLeads(List<Part> parts, StringBuilder b)
        {
            var found = parts.SelectMany(p => p.Scan.Leads.Select(l => new { On = p, Lead = l })).GroupBy(x => x.Lead.Rule.Id).Select(g => new { Rule = g.First().Lead.Rule, Yes = g.Where(x => x.Lead.Decision == "Accepted").ToList(), Rest = g.Where(x => x.Lead.Decision != "Accepted").ToList() })
                .Where(g => g.Yes.Count > 0).OrderBy(g => g.Rule.Level).ThenByDescending(g => Computers(g.Yes.Select(x => x.On))).ToList();
            int total = Computers(parts);
            b.Append("<h2>Leads accepted by the examiner</h2><p class=\"q\">These came from fixed rules and were then accepted by the examiner on each computer. A lead is an indicator, not proof.</p>");
            if (found.Count == 0) { b.Append("<p>None.</p>"); return; }
            foreach (var g in found)
            {
                b.Append("<h3>" + E(g.Rule.Name) + " (" + g.Rule.Level.ToString().ToLowerInvariant() + " priority)</h3><p>" + E(g.Rule.Why) + "</p><p><b>Accepted on " + N(Computers(g.Yes.Select(x => x.On))) + " of " + Some(total, "computer", "computers") + ":</b> " + V(Names(g.Yes.Select(x => x.On))) + "</p>");
                if (g.Rest.Count > 0) b.Append("<p>Also raised on: " + V(string.Join(", ", g.Rest.Select(x => x.On.Name + (x.Lead.Decision == "" ? " (not reviewed)" : " (" + x.Lead.Decision.ToLowerInvariant() + ")")))) + "</p>");
                if (g.Rule.Techniques.Length > 0) b.Append("<p>MITRE ATT&amp;CK: " + E(g.Rule.AttackText) + "</p>");
                foreach (var x in g.Yes.Where(x => x.Lead.Reason.Trim() != "")) b.Append(Note("Examiner reason, " + x.On.Name + ":", x.Lead.Reason));
                b.Append(Table(new[] { "Computer", "Time (UTC)", "Artifact", "Found in", "Value", "Row" }, g.Yes.SelectMany(x => x.Lead.Rows.Take(CaseRows).Select(r => new[] { V(x.On.Name), V(r.View[1]), E(r.Artifact), E(r.View[2]), V(r.View[3]), r.View[4] }))));
                foreach (var x in g.Yes.Where(x => x.Lead.Total > CaseRows)) b.Append("<p>" + V(x.On.Name) + ": showing " + CaseRows + " of " + N(x.Lead.Total) + " matching rows.</p>");
                b.Append("<p class=\"q\">" + string.Join("<br>", g.Yes.Select(x => V(x.On.Name) + ": accepted by " + V(x.Lead.DecidedBy) + ", " + E(x.Lead.DecidedUtc) + " UTC")) + "<br>Rule: " + E(g.Rule.Id) + "</p>");
            }
            var tech = found.SelectMany(g => g.Rule.Techniques.Select(t => new { Id = Attack.Current(t), g.Rule.Name, On = g.Yes.Select(x => x.On) })).GroupBy(x => x.Id).OrderBy(g => g.Key, StringComparer.Ordinal).ToList();
            if (tech.Count > 0) b.Append("<h3>MITRE ATT&amp;CK techniques of the accepted leads</h3>" + Table(new[] { "Technique", "Name", "Leads", "Computers" }, tech.Select(g => new[] { E(g.Key), E(Attack.Name(g.Key)), E(string.Join("; ", g.Select(x => x.Name).Distinct())), V(Names(g.SelectMany(x => x.On))) })) + AttackCredit);
        }

        static void CaseIocs(CaseInput d, List<Part> parts, StringBuilder b, List<string> trouble, Action<string> progress, CancellationToken stop)
        {
            IndicatorSet set = IndicatorSet.Parse(d.Indicators); var on = new Dictionary<Indicator, List<string>>(); var example = new Dictionary<Indicator, string>(); long rows = 0;
            foreach (Part p in parts)
            {
                IocResult r = set.Check(p.M.Files.Select(f => new KeyValuePair<string, string>(f, d.Label(f))), a => progress(p.Name + ", " + a), stop);
                rows += r.Rows; trouble.AddRange(r.Problems.Select(x => p.Name + ", indicators: " + x));
                foreach (Indicator i in set.Items.Where(x => x.Total > 0)) { if (!on.ContainsKey(i)) on[i] = new List<string>(); on[i].Add(p.Name + " (" + Some(i.Total, "row", "rows") + ")"); }
                foreach (IocHit h in r.Hits) if (!example.ContainsKey(h.Indicator)) example[h.Indicator] = p.Name + ", " + h.Row.Artifact + ": " + h.Row.View[5];
            }
            b.Append("<h2>Indicator check</h2><p>" + N(on.Count) + " of " + Some(set.Items.Count, "indicator was", "indicators were") + " found, in " + rows.ToString("#,0", CultureInfo.InvariantCulture) + " rows that were checked on " + Some(Computers(parts), "computer", "computers") + ".</p><p class=\"q\">" + E(set.Describe()) + ". The list is saved beside this report in a file that ends in .indicators.txt, SHA-256 " + Integrity.Hex(new UTF8Encoding(false).GetBytes(d.Indicators))
                + ". Checked offline. A match shows that the text appears in the results, not that it was harmful. No match does not show that the item was never present.</p>");
            var list = on.OrderByDescending(x => x.Value.Count).ThenBy(x => x.Key.Value, StringComparer.Ordinal).ToList();
            if (list.Count > 0) b.Append(Table(new[] { "Indicator", "Type", "Found on", "Example" }, list.Take(CaseIndicators).Select(x => { string e; example.TryGetValue(x.Key, out e); return new[] { V(x.Key.Value), E(x.Key.Name), V(string.Join(", ", x.Value)), V(e) }; })));
            if (list.Count > CaseIndicators) b.Append("<p>" + N(list.Count - CaseIndicators) + " more indicators were found and are not listed here.</p>");
            if (set.Items.Any(i => i.Type == IocType.MD5)) b.Append("<p>MD5 hashes cannot be expected to match, because Daleel records SHA-1 and SHA-256 only.</p>");
            if (set.Unused.Count > 0) b.Append("<h3>Lines of the list that were not used</h3>" + List(set.Unused.Take(50)) + (set.Unused.Count > 50 ? "<p>" + N(set.Unused.Count - 50) + " more.</p>" : ""));
        }

        public static CaseOutcome MakeCase(CaseInput d, DateTime now, Action<string> progress, CancellationToken stop)
        {
            CaseOutcome o = BuildCase(d, now, progress, stop);
            stop.ThrowIfCancellationRequested();
            o.File = Save(d.Folder + "\\", o.Html, now, "Daleel_Case_Report_");
            if (d.Indicators.Trim() != "") File.WriteAllText(o.File + ".indicators.txt", d.Indicators, new UTF8Encoding(false));
            return o;
        }
    }
}
