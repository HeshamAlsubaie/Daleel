using System;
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
        const int CaseReportView = 6;
        AnalystFile caseFields; DispatcherTimer caseTimer; bool settingCase; CancellationTokenSource caseRun;

        void BuildCaseReport()
        {
            caseTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(800) };
            caseTimer.Tick += (s, e) => { if (!FlushCase()) Warn("The case report details could not be saved. Check that the case folder can be written to."); };
            foreach (string f in ReportFields) Box("CaseReport" + f).TextChanged += (s, e) => { if (!settingCase) { caseTimer.Stop(); caseTimer.Start(); } };
            Btn("CaseReportBtn").Click += (s, e) => CreateCaseReport();
            Btn("OpenCaseReportBtn").Click += (s, e) => { string f = Btn("OpenCaseReportBtn").Tag as string; if (f != null) Process.Start("explorer.exe", "\"" + f + "\""); };
        }

        void OpenCaseFields()
        {
            caseFields = new AnalystFile(caseFile.Folder + "\\", "analyst_case_report.csv", "Field", "Value");
            if (caseFields.Error != null) Warn(caseFields.Error);
            settingCase = true;
            foreach (string f in ReportFields) { string[] r = caseFields.Rows.FirstOrDefault(x => x[0] == f); Box("CaseReport" + f).Text = r == null ? "" : r[1]; }
            settingCase = false;
            Btn("OpenCaseReportBtn").Tag = null; Show("OpenCaseReportBtn", false); Txt("CaseStatus").Text = "";
        }

        bool FlushCase()
        {
            if (caseTimer == null) return true;
            caseTimer.Stop();
            if (caseFields == null || caseFields.Error != null) return true;
            var now = ReportFields.Select(f => new[] { f, Box("CaseReport" + f).Text }).Where(r => r[1] != "").ToList();
            if (now.Count == caseFields.Rows.Count && now.Zip(caseFields.Rows, (a, b) => a[0] == b[0] && a[1] == b[1]).All(x => x)) return true;
            var old = caseFields.Rows.ToList();
            caseFields.Rows.Clear(); caseFields.Rows.AddRange(now);
            try { Directory.CreateDirectory(caseFile.Folder + "\\"); caseFields.Save(); return true; } catch (Exception) { caseFields.Rows.Clear(); caseFields.Rows.AddRange(old); return false; }
        }

        void ShowMachineRoom()
        {
            bool wide = pageName == "Report" || pageName == "Machines" && MachineView == CaseReportView;
            Show("DetailPane", !wide); Show("DetailSplit", !wide);
            Grid.SetRowSpan(Get<DockPanel>("PageMachines"), MachineView == CaseReportView ? 3 : 1);
        }

        string DescribeCaseReport()
        {
            var use = machines.Where(m => m.Problem == "").ToList(); int left = machines.Count - use.Count;
            if (use.Count == 0) return "Add collections first, in the Computers view.";
            return "One report for " + Count(use.Select(m => m.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count(), "computer", "computers") + " in " + Count(use.Count, "collection", "collections") + (left > 0 ? ". Not used: " + left + " (the Computers view shows why)" : "")
                + ".\nIt describes only bookmarks and accepted leads, so open each collection and review its leads first."
                + (Box("IocBox").Text.Trim() == "" ? "" : "\nIt also checks every computer against the list on the Indicators page.");
        }

        async void CreateCaseReport()
        {
            if (caseFile == null || !machines.Any(m => m.Problem == "")) { Txt("MachineCount").Text = "Add collections first, in the Computers view."; return; }
            FlushNote(); FlushReason();
            if (!FlushCase()) { Warn("The case report details could not be saved. Check that the case folder can be written to."); return; }
            var d = new CaseInput { Folder = caseFile.Folder, Title = Box("CaseReportTitle").Text, CaseNumber = Box("CaseReportCaseNumber").Text, Examiner = Box("CaseReportExaminer").Text, Organisation = Box("CaseReportOrganisation").Text, Summary = Box("CaseReportSummary").Text,
                Indicators = Box("IocBox").Text, Machines = machines.ToList(), Label = Label, GuiVersion = typeof(MainView).Assembly.GetName().Version.ToString(3), CoreVersion = coreVersion };
            var stop = MachineStart(); caseRun = stop; Show("OpenCaseReportBtn", false);
            Txt("CaseStatus").Foreground = Color("Dim"); Txt("CaseStatus").Text = "Working...";
            Action<string> say = n => Window.Dispatcher.BeginInvoke(new Action(() => { if (stop == machineStop && !stop.IsCancellationRequested && !Btn("CaseReportBtn").IsEnabled) Txt("CaseStatus").Text = Words.F("Reading {0}...", SafeText.Show(n)); }));
            try
            {
                CaseOutcome o = await Task.Run(() => Report.MakeCase(d, DateTime.UtcNow, say, stop.Token));
                if (caseFile == null || caseFile.Folder != d.Folder) return;
                if (stop == machineStop) MachineBusy(false);
                Txt("CaseStatus").Foreground = Color(o.Changed > 0 ? "Red" : o.NoHashes + o.Open + o.Problems > 0 ? "Amber" : "Green");
                Txt("CaseStatus").Text = Words.F("Saved {0}.", Path.GetFileName(o.File)) + " It has " + Count(o.Accepted, "accepted lead", "accepted leads") + " and " + Count(o.Bookmarks, "bookmark", "bookmarks") + "."
                    + (o.Changed > 0 ? "\nWarning: result files changed or missing since collection, in " + Count(o.Changed, "collection", "collections") + "." : o.NoHashes == 0 ? "\nAll result files match their saved hashes." : "")
                    + (o.NoHashes > 0 ? "\nHashes could not be checked for " + Count(o.NoHashes, "collection", "collections") + "." : "")
                    + (o.Open > 0 ? "\nLeads not reviewed yet: " + N(o.Open) + ". The report says so." : "") + (o.Problems > 0 ? "\nProblems listed in the report: " + N(o.Problems) + "." : "");
                Btn("OpenCaseReportBtn").Tag = o.File; Show("OpenCaseReportBtn", true);
            }
            catch (OperationCanceledException) { if (stop == caseRun) Txt("CaseStatus").Text = "Stopped. No report was made."; }
            catch (Exception ex) { if (stop == machineStop) { MachineBusy(false); Txt("CaseStatus").Foreground = Color("Red"); Txt("CaseStatus").Text = Words.F("The report could not be made: {0}", ex.Message); } }
        }
    }
}
