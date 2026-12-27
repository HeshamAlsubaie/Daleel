using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;

namespace DaleelGui
{
    public partial class MainView
    {
        static readonly string[] LeadHeader = { "Artifact", "Time (UTC)", "Found in", "Value", "Row" };
        static readonly string[] ReportFields = { "Title", "CaseNumber", "Examiner", "Organisation", "Summary" };
        RowTable leadRows;
        LeadScan scan; string scanFolder; Task<bool> scanning; CancellationTokenSource scanStop;
        LeadStore leadStore; AnalystFile reportFile;
        Lead lead; bool settingLead, settingReport;
        DispatcherTimer reasonTimer, reportTimer;

        void BuildLeadPages()
        {
            leadRows = new RowTable(Get<DataGrid>("LeadGrid"), Select, ToggleMark, UpdateFind);
            Get<ListBox>("LeadList").SelectionChanged += (s, e) => { if (settingLead) return; var i = Get<ListBox>("LeadList").SelectedItem as ListBoxItem; ShowLead(i == null ? null : (Lead)i.Tag); };
            Btn("AcceptBtn").Click += (s, e) => Decide("Accepted");
            Btn("DismissBtn").Click += (s, e) => Decide("Dismissed");
            Btn("CoverageBtn").Click += (s, e) => { if (scan != null) { Get<ListBox>("LeadList").SelectedItem = null; ShowLead(null); } };
            reasonTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(800) };
            reasonTimer.Tick += (s, e) => { if (!FlushReason()) Warn("The reason could not be saved. Check that the results folder can be written to."); };
            Box("ReasonBox").TextChanged += (s, e) => { if (!settingLead && lead != null) { reasonTimer.Stop(); reasonTimer.Start(); } };
            reportTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(800) };
            reportTimer.Tick += (s, e) => { if (!FlushReport()) Warn("The report details could not be saved. Check that the results folder can be written to."); };
            foreach (string f in ReportFields) Box("Report" + f).TextChanged += (s, e) => { if (!settingReport) { reportTimer.Stop(); reportTimer.Start(); } };
            Btn("CreateReportBtn").Click += (s, e) => CreateReport();
            Btn("OpenReportBtn").Click += (s, e) => { string f = Btn("OpenReportBtn").Tag as string; if (f != null) Process.Start("explorer.exe", "\"" + f + "\""); };
        }

        void OpenAnalystFiles()
        {
            if (scanStop != null) scanStop.Cancel();
            scan = null; scanFolder = null; scanning = null; lead = null;
            leadStore = new LeadStore(folder);
            reportFile = new AnalystFile(folder, "analyst_report.csv", "Field", "Value");
            foreach (string x in new[] { leadStore.Error, reportFile.Error }) if (x != null) Warn(x);
            settingReport = true;
            foreach (string f in ReportFields) { string[] r = reportFile.Rows.FirstOrDefault(x => x[0] == f); Box("Report" + f).Text = r == null ? "" : r[1]; }
            settingReport = false;
            Btn("OpenReportBtn").Tag = null; Show("OpenReportBtn", false); Txt("ReportStatus").Text = "";
            UpdateLeadCount();
        }

        Dictionary<string, string> ArtifactFiles()
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in Get<ListBox>("FileList").Items.Cast<ListBoxItem>().Select(i => i.Tag as string).Where(p => p != null && p != AllFiles)) { string k = Path.GetFileNameWithoutExtension(p); if (!d.ContainsKey(k)) d[k] = p; }
            return d;
        }

        Task<bool> EnsureScan() { if (scan != null && scanFolder == folder) return Task.FromResult(true); return scanning ?? (scanning = Scan()); }

        async Task<bool> Scan()
        {
            string dir = folder; var stop = scanStop = new CancellationTokenSource();
            Dictionary<string, string> files = ArtifactFiles();
            LeadScan s;
            try { s = await Task.Run(() => RuleSet.Run(files, Label, stop.Token)); }
            catch (OperationCanceledException) { return false; }
            catch (Exception ex) { if (dir == folder && !stop.IsCancellationRequested) { scanning = null; Txt("LeadCount").Text = Words.F("The rules could not be checked: {0}", ex.Message); } return false; }
            if (dir != folder || stop.IsCancellationRequested) return false;
            List<string> changed = leadStore.Apply(s.Leads);
            scan = s; scanFolder = dir; scanning = null;
            UpdateLeadCount();
            if (changed.Count > 0) Warn(Words.F("The matching rows changed since you decided on these leads, so they need a new review:\n\n{0}", string.Join("\n", changed)));
            return true;
        }

        void UpdateLeadCount()
        {
            int n = scan == null ? 0 : scan.Leads.Count(l => l.Decision == "");
            Get<RadioButton>("NavLeads").Content = "Leads" + (n == 0 ? "" : " (" + n + ")");
        }

        async void ShowLeads()
        {
            if (folder == null) { Txt("LeadCount").Text = "No collections yet. Run one on the Collect page, or open another folder."; return; }
            if (scan == null) { Get<ListBox>("LeadList").Items.Clear(); ShowLead(null); Txt("LeadCount").Text = "Checking the rules..."; }
            string dir = folder;
            if (!await EnsureScan() || dir != folder || pageName != "Leads") return;
            FillLeads(lead == null ? scan.Leads.FirstOrDefault() : lead);
        }

        void FillLeads(Lead select)
        {
            var list = Get<ListBox>("LeadList");
            settingLead = true; list.Items.Clear();
            foreach (Lead l in scan.Leads)
            {
                var p = new StackPanel();
                p.Children.Add(new TextBlock { Text = l.Rule.Name });
                p.Children.Add(new TextBlock { Text = l.Rule.Level.ToString() + ", " + Count(l.Total, "row", "rows") + (l.Decision == "" ? "" : ", " + l.Decision.ToLowerInvariant()), FontSize = 12, Foreground = Color(l.Decision != "" ? "Dim" : l.Rule.Level == Severity.High ? "Red" : l.Rule.Level == Severity.Medium ? "Amber" : "Dim") });
                var i = new ListBoxItem { Content = p, Tag = l, Opacity = l.Decision == "Dismissed" ? 0.55 : 1 };
                System.Windows.Automation.AutomationProperties.SetName(i, l.Rule.Name);
                list.Items.Add(i);
                if (l == select) { list.SelectedItem = i; }
            }
            settingLead = false;
            if (list.SelectedItem != null) list.ScrollIntoView(list.SelectedItem);
            int open = scan.Leads.Count(l => l.Decision == "");
            Txt("LeadCount").Text = (scan.Leads.Count == 0 ? "No leads. This does not mean the computer is clean." : Words.F("{0}, {1} to review. Leads are suggestions, not proof.", Count(scan.Leads.Count, "lead", "leads"), N(open)))
                + " " + Words.F("{0} of {1} rules could be checked.", scan.Checked.Count, scan.Checked.Count + scan.NotChecked.Count) + (scan.Problems.Count > 0 ? " " + Words.F("{0}, see Rules checked.", Count(scan.Problems.Count, "problem", "problems")) : "");
            ShowLead(select);
        }

        void ShowLead(Lead l)
        {
            FlushReason();
            lead = l; Select(null);
            settingLead = true; Box("ReasonBox").Text = l == null ? "" : l.Reason; settingLead = false;
            Show("LeadPanel", l != null); Show("CoverageBox", l == null);
            if (l == null)
            {
                Box("CoverageBox").Text = scan == null ? "" : "CHECKED" + "\r\n" + string.Join("\r\n", scan.Checked) + "\r\n\r\n" + "NOT CHECKED (artifact not collected, or no data)" + "\r\n" + (scan.NotChecked.Count == 0 ? "None" : string.Join("\r\n", scan.NotChecked)) + (scan.Problems.Count == 0 ? "" : "\r\n\r\n" + "PROBLEMS" + "\r\n" + string.Join("\r\n", scan.Problems));
                leadRows.Set(new string[0], new List<Row>());
                return;
            }
            Txt("LeadName").Text = l.Rule.Name;
            Txt("LeadWhy").Text = l.Rule.Why;
            Txt("LeadNext").Text = Words.F("Next: {0}", l.Rule.Next);
            Txt("LeadAttack").Text = l.Rule.Techniques.Length == 0 ? "" : "MITRE ATT&CK: " + l.Rule.AttackText; Show("LeadAttack", l.Rule.Techniques.Length > 0);
            Txt("LeadState").Text = (l.Decision == "" ? "Not reviewed." : Words.F("{0} by {1}, {2} UTC.", l.Decision, l.DecidedBy, l.DecidedUtc)) + (l.Total > l.Rows.Count ? " " + Words.F("Showing the first {0} of {1} rows.", N(l.Rows.Count), N(l.Total)) : "");
            Btn("AcceptBtn").Content = l.Decision == "Accepted" ? "Undo accept" : "Accept"; Btn("DismissBtn").Content = l.Decision == "Dismissed" ? "Undo dismiss" : "Dismiss";
            Btn("AcceptBtn").IsEnabled = Btn("DismissBtn").IsEnabled = leadStore.Error == null; Box("ReasonBox").IsReadOnly = leadStore.Error != null;
            FlagRows(l.Rows);
            leadRows.Set(LeadHeader, l.Rows);
        }

        void Decide(string decision)
        {
            if (lead == null) return;
            reasonTimer.Stop();
            try { leadStore.Set(lead, lead.Decision == decision ? "" : decision, Box("ReasonBox").Text); }
            catch (Exception ex) { Warn(Words.F("The decision could not be saved: {0}", ex.Message)); return; }
            UpdateLeadCount(); FillLeads(lead);
        }

        bool FlushReason()
        {
            if (reasonTimer == null) return true;
            reasonTimer.Stop();
            if (lead == null || leadStore == null || leadStore.Error != null || lead.Reason == Box("ReasonBox").Text) return true;
            try { leadStore.Set(lead, lead.Decision, Box("ReasonBox").Text); return true; } catch (Exception) { return false; }
        }

        bool FlushReport()
        {
            if (reportTimer == null) return true;
            reportTimer.Stop();
            if (reportFile == null || reportFile.Error != null) return true;
            var now = ReportFields.Select(f => new[] { f, Box("Report" + f).Text }).Where(r => r[1] != "").ToList();
            if (now.Count == reportFile.Rows.Count && now.Zip(reportFile.Rows, (a, b) => a[0] == b[0] && a[1] == b[1]).All(x => x)) return true;
            var old = reportFile.Rows.ToList();
            reportFile.Rows.Clear(); reportFile.Rows.AddRange(now);
            try { reportFile.Save(); return true; } catch (Exception) { reportFile.Rows.Clear(); reportFile.Rows.AddRange(old); return false; }
        }

        async void ShowReport()
        {
            Btn("CreateReportBtn").IsEnabled = false;
            if (folder == null) { Txt("ReportContents").Text = "No collections yet. Run one on the Collect page, or open another folder."; return; }
            string dir = folder;
            if (scan == null) Txt("ReportContents").Text = "Checking the rules...";
            if (!await EnsureScan() || dir != folder) { if (dir == folder) Txt("ReportContents").Text = "The rules could not be checked, so a report cannot be made. See the Leads page."; return; }
            int yes = scan.Leads.Count(l => l.Decision == "Accepted"), open = scan.Leads.Count(l => l.Decision == "");
            Txt("ReportContents").Text = Words.F("The report will include {0} with notes, {1}, the limits of the examination, a hash check of the results and the commands that were run.", Count(store.Items.Count, "bookmark", "bookmarks"), Count(yes, "accepted lead", "accepted leads")) + (iocSaved.Trim() == "" ? "" : " It will also include the indicator check.")
                + (open > 0 ? "\n" + Words.F("Leads not reviewed yet: {0}. The report will say so.", N(open)) : "") + (store.Error != null ? "\n" + "Bookmarks could not be read and will be missing." : "");
            Txt("ReportContents").Foreground = Color(open > 0 || store.Error != null ? "Amber" : "Dim");
            Btn("CreateReportBtn").IsEnabled = store.Error == null;
        }

        async void CreateReport()
        {
            if (scan == null || folder == null) return;
            FlushNote(); FlushReport();
            string dir = folder, info; ArtifactFiles().TryGetValue("SystemInfo", out info);
            var d = new ReportInput { Folder = dir, Title = Box("ReportTitle").Text, CaseNumber = Box("ReportCaseNumber").Text, Examiner = Box("ReportExaminer").Text, Organisation = Box("ReportOrganisation").Text, Summary = Box("ReportSummary").Text,
                Bookmarks = store.Items.ToList(), Scan = scan, SystemInfo = info, IndicatorFiles = IocFiles(), GuiVersion = typeof(MainView).Assembly.GetName().Version.ToString(3), CoreVersion = coreVersion };
            Btn("CreateReportBtn").IsEnabled = false; Show("OpenReportBtn", false);
            Txt("ReportStatus").Foreground = Color("Dim"); Txt("ReportStatus").Text = "Checking hashes and writing the report...";
            try
            {
                HashCheck h = null; string file = await Task.Run(() => { h = Integrity.Verify(dir, CancellationToken.None); DateTime now = DateTime.UtcNow; return Report.Save(dir, Report.Build(d, h, now, CancellationToken.None), now); });
                if (dir != folder) return;
                bool bad = h.Changed.Count + h.Missing.Count > 0;
                Txt("ReportStatus").Foreground = Color(bad ? "Red" : h.Source == "" ? "Amber" : "Green");
                Txt("ReportStatus").Text = Words.F("Saved {0}.", Path.GetFileName(file)) + " " + (bad ? Words.F("Warning: result files changed since collection: {0}, missing: {1}.", N(h.Changed.Count), N(h.Missing.Count)) : h.Source == "" ? "This collection has no saved hashes to check." : "All result files match their saved hashes.");
                Btn("OpenReportBtn").Tag = file; Show("OpenReportBtn", true);
            }
            catch (Exception ex) { if (dir == folder) { Txt("ReportStatus").Foreground = Color("Red"); Txt("ReportStatus").Text = Words.F("The report could not be made: {0}", ex.Message); } }
            finally { if (dir == folder) Btn("CreateReportBtn").IsEnabled = true; }
        }
    }
}
