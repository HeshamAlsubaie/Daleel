using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace DaleelGui
{
    public partial class MainView
    {
        static readonly string[] MachineViews = { "Computers", "Search", "Timeline", "Indicators", "Leads", "Rare and shared items", "Case report" };
        RowTable machineRows; CaseFile caseFile; List<Machine> machines = new List<Machine>();
        CancellationTokenSource machineStop; bool settingMachines; string machineShown = "";

        int MachineView { get { return Combo("MachineView").SelectedIndex; } }

        void BuildMachinePage()
        {
            machineRows = new RowTable(Get<DataGrid>("MachineGrid"), Select, ToggleMark, UpdateFind);
            foreach (string s in MachineViews) Combo("MachineView").Items.Add(new ComboBoxItem { Content = s });
            foreach (string s in new[] { "On one computer only", "On several, but not all", "On all computers", "Everything" }) Combo("MachineSpread").Items.Add(new ComboBoxItem { Content = s });
            Combo("MachineView").SelectedIndex = 0; Combo("MachineSpread").SelectedIndex = 0;
            Combo("MachineView").SelectionChanged += (s, e) => { if (!settingMachines) SwitchMachineView(); };
            Combo("MachineSpread").SelectionChanged += (s, e) => { if (!settingMachines && machineShown != "") RunMachines(); };
            foreach (string n in new[] { "MachineQuery", "MachineFrom", "MachineTo" }) Box(n).KeyDown += (s, e) => { if (e.Key == Key.Enter) RunMachines(); };
            Btn("MachineGoBtn").Click += (s, e) => RunMachines();
            Btn("MachineStopBtn").Click += (s, e) => { if (machineStop != null) machineStop.Cancel(); MachineBusy(false); if (MachineView != CaseReportView) Txt("MachineCount").Text = "Stopped. No results are shown."; };
            BuildCaseReport();
            Btn("MachineAddBtn").Click += (s, e) => { string p = PickFolder("Choose a Daleel results folder, or a folder that holds several"); if (p != null) AddMachines(p); };
            Btn("MachineAddAllBtn").Click += (s, e) => AddMachines(Box("OutBox").Text.Trim().Trim('"'));
            Btn("MachineCaseBtn").Click += (s, e) => { string p = PickFolder("Choose the case folder. The list of computers is kept there in " + CaseFile.FileName); if (p != null) OpenCase(p); };
            Btn("MachineRemoveBtn").Click += (s, e) => {
                if (current == null || caseFile == null || MachineView != 0) return;
                try { caseFile.Remove(current.File); } catch (Exception ex) { Warn(Words.F("The case could not be saved: {0}", ex.Message)); return; }
                LoadMachines();
            };
            Btn("MachineOpenBtn").Click += (s, e) => { if (current != null && MachineView == 0) OpenRun(current.File.TrimEnd('\\')); };
            Btn("MachineSaveBtn").Click += (s, e) => { string f = SaveMachines(); if (f != null) Msg(Words.F("Saved {0}.", f), MessageBoxButton.OK, MessageBoxImage.Information); };
        }

        string Owner(string file)
        {
            Machine m = machines.FirstOrDefault(x => file.StartsWith(x.Folder + "\\", StringComparison.OrdinalIgnoreCase));
            return m == null ? null : m.Folder;
        }

        void ShowMachines()
        {
            string root = Box("OutBox").Text.Trim().Trim('"');
            if (caseFile == null) { if (root.Length > 2 && Path.IsPathRooted(root)) OpenCase(root); else Txt("MachineCount").Text = "Choose an output folder on the Collect page, or select Open case..."; }
            else { ShowMachineControls(); if (MachineView == CaseReportView) Txt("MachineCount").Text = DescribeCaseReport(); if (machineShown == "" && MachineView == 0) LoadMachines(); }
        }

        public void OpenCase(string dir)
        {
            if (!FlushCase()) Warn("The case report details could not be saved. Check that the case folder can be written to.");
            caseFile = new CaseFile(dir);
            if (caseFile.Error != null) Warn(caseFile.Error);
            OpenCaseFields();
            settingMachines = true; Combo("MachineView").SelectedIndex = 0; settingMachines = false;
            LoadMachines();
        }

        public void AddMachines(string dir)
        {
            if (caseFile == null) { ShowMachines(); if (caseFile == null) return; }
            int n; List<string> found;
            try { found = Machine.Find(dir); n = caseFile.Add(found); }
            catch (Exception ex) { Warn(Words.F("The collections could not be added: {0}", ex.Message)); return; }
            if (found.Count == 0) { Warn(Words.F("No Daleel results were found in {0} or up to three folders below it.", dir)); return; }
            if (n == 0) { Warn("These collections are already in the case."); return; }
            settingMachines = true; Combo("MachineView").SelectedIndex = 0; settingMachines = false;
            LoadMachines();
        }

        CancellationTokenSource MachineStart()
        {
            if (machineStop != null) machineStop.Cancel();
            machineStop = new CancellationTokenSource(); machineShown = "";
            machineRows.Set(new string[0], new List<Row>()); if (pageName == "Machines") Select(null);
            MachineBusy(true);
            return machineStop;
        }

        void MachineBusy(bool on) { Show("MachineStopBtn", on); Btn("MachineSaveBtn").IsEnabled = !on && machineRows.Rows.Count > 0; Btn("MachineGoBtn").IsEnabled = !on; Btn("CaseReportBtn").IsEnabled = !on; }

        async void LoadMachines()
        {
            var stop = MachineStart(); CaseFile c = caseFile; List<string> dirs = c.Items;
            ShowMachineControls(); Txt("MachineCount").Text = "Reading the collections...";
            List<Machine> list;
            try { list = await Task.Run(() => dirs.Select(d => { stop.Token.ThrowIfCancellationRequested(); return Machine.Load(d, stop.Token); }).ToList()); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) { MachineBusy(false); Txt("MachineCount").Text = Words.F("The case could not be read: {0}", ex.Message); } return; }
            if (stop.IsCancellationRequested || c != caseFile) return;
            machines = list;
            if (MachineView == 0) DrawMachines(CrossSearch.Overview(list)); else MachineBusy(false);
            int bad = list.Count(m => m.Problem != ""), names = list.Where(m => m.Problem == "").Select(m => m.Name).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            Txt("MachineCount").Text = list.Count == 0 ? "Add the collections of every computer in this case. You can choose one results folder, or a folder that holds many. The original folders are only read."
                : Count(names, "computer", "computers") + " in " + Count(list.Count, "collection", "collections") + (bad > 0 ? ", " + bad + " not used (see Note)" : "") + ". Choose what to look at in the list above.";
            Txt("MachineCount").Text += "\nCase file: " + c.Folder + "\\" + CaseFile.FileName;
        }

        void ShowMachineControls()
        {
            int v = MachineView;
            Show("MachineManage", v == 0); Show("MachineAsk", v != 0);
            Show("MachineQueryPart", v == 1 || v == 2); Show("MachinePeriod", v == 2); Show("MachineSpread", v == 5);
            bool report = v == CaseReportView; Show("MachineGoBtn", !report); Show("MachineSaveBtn", !report); Show("MachineGrid", !report); Show("CaseReportPane", report); ShowMachineRoom();
            Btn("MachineGoBtn").Content = v == 1 ? "Search" : v == 3 ? "Check" : "Show";
        }

        void SwitchMachineView()
        {
            if (caseFile == null) { ShowMachineControls(); return; }
            if (MachineView == 0) { LoadMachines(); return; }
            if (machineStop != null) machineStop.Cancel();
            Box("MachineQuery").Text = "";
            machineShown = ""; machineRows.Set(new string[0], new List<Row>()); Select(null); ShowMachineControls(); MachineBusy(false);
            Txt("MachineCount").Text = MachineView == 1 ? "Type at least 2 characters to search every artifact on every computer."
                : MachineView == 2 ? "One timeline for all computers. Leave the period empty to see the newest events, or enter times in UTC like 2026-03-14 09:00:00."
                : MachineView == 3 ? "Checks every computer against the list on the Indicators page."
                : MachineView == CaseReportView ? DescribeCaseReport()
                : MachineView == 4 ? "Runs the lead rules on every computer and shows which leads they share."
                : "Shows items such as services, autoruns and programs by how many computers have them.";
        }

        public async void RunMachines()
        {
            int v = MachineView; if (v == 0 || v == CaseReportView || caseFile == null) return;
            var use = machines.Where(m => m.Problem == "").ToList();
            if (use.Count == 0) { Txt("MachineCount").Text = "Add collections first, in the Computers view."; return; }
            string q = Box("MachineQuery").Text.Trim(), a = Box("MachineFrom").Text.Trim(), b = Box("MachineTo").Text.Trim(), list = Box("IocBox").Text; int spread = Combo("MachineSpread").SelectedIndex;
            DateTime d1 = default(DateTime), d2 = d1;
            if (v == 1 && q.Length < 2) { Txt("MachineCount").Text = "Type at least 2 characters."; return; }
            if (v == 2 && (a != "" && !Row.TryTime(a, out d1) || b != "" && !Row.TryTime(b, out d2))) { Warn(Words.F("Enter both times in UTC like this: {0}", "2026-03-14 09:00:00")); return; }
            if (v == 2 && a != "" && b != "" && d2 < d1) { Warn("The end time is before the start time."); return; }
            if (v == 3 && list.Trim() == "") { Txt("MachineCount").Text = "The list on the Indicators page is empty. Add indicators there first."; return; }
            var stop = MachineStart(); Txt("MachineCount").Text = "Working...";
            Action<string> say = n => Window.Dispatcher.BeginInvoke(new Action(() => { if (stop == machineStop && !stop.IsCancellationRequested && machineShown == "") Txt("MachineCount").Text = Words.F("Reading {0}...", SafeText.Show(n)); }));
            CrossResult r;
            try
            {
                r = await Task.Run(() => v == 1 ? CrossSearch.Search(use, q, Label, say, stop.Token)
                    : v == 2 ? CrossSearch.Timeline(use, a == "" ? (DateTime?)null : d1, b == "" ? (DateTime?)null : d2, q, CrossSearch.Cap, say, stop.Token)
                    : v == 3 ? CrossSearch.Indicators(use, IndicatorSet.Parse(list), IocHeader, Label, say, stop.Token)
                    : v == 4 ? CrossSearch.Leads(use, Label, say, stop.Token) : CrossSearch.Shared(use, spread, Label, say, stop.Token));
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) { MachineBusy(false); Txt("MachineCount").Text = Words.F("This could not be finished: {0}", ex.Message); } return; }
            if (stop.IsCancellationRequested) return;
            DrawMachines(r);
            int left = machines.Count - use.Count;
            Txt("MachineCount").Text = SafeText.Show(r.Text) + (left > 0 ? "\n" + Count(left, "collection was", "collections were") + " not used. The Computers view shows why." : "")
                + (r.Problems.Count > 0 ? "\n" + Words.F("Not read completely: {0}", string.Join("; ", r.Problems.Take(4)) + (r.Problems.Count > 4 ? "; and " + (r.Problems.Count - 4) + " more" : "")) : "");
            Txt("MachineCount").ToolTip = r.Problems.Count > 4 ? string.Join("\n", r.Problems.Take(40)) : null;
        }

        void DrawMachines(CrossResult r)
        {
            machineShown = MachineViews[MachineView];
            FlagRows(r.Rows.Where(x => x.Number > 0 && !Outside(x.File)));
            machineRows.Set(r.Header, r.Rows); MachineBusy(false);
            if (pageName == "Machines") Select(null);
        }

        public void FindOnMachines(string q)
        {
            settingMachines = true; Combo("MachineView").SelectedIndex = 1; settingMachines = false;
            ShowMachineControls(); Box("MachineQuery").Text = q; RunMachines();
        }

        void MachinesAround(DateTime t)
        {
            settingMachines = true; Combo("MachineView").SelectedIndex = 2; settingMachines = false;
            ShowMachineControls(); Box("MachineQuery").Text = ""; Box("MachineFrom").Text = T(t.AddMinutes(-5)); Box("MachineTo").Text = T(t.AddMinutes(5)); RunMachines();
        }

        public string SaveMachines()
        {
            if (caseFile == null || machineShown == "") return null;
            string p = caseFile.Folder + "\\case_" + machineShown.ToLowerInvariant().Replace(' ', '_') + "_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture), f = p + ".csv";
            for (int i = 2; File.Exists(f); i++) f = p + "_" + i + ".csv";
            try
            {
                var head = machineRows.Grid.Columns.Skip(1).Select(c => ((TextBlock)c.Header).Text).Concat(new[] { "SourceFile", "SourceRow" });
                File.WriteAllLines(f, new[] { Csv.Line(head) }.Concat(machineRows.Rows.Select(r => Csv.Line(r.View.Concat(new[] { r.File, r.Number == 0 ? "" : r.Number.ToString(CultureInfo.InvariantCulture) })))), new UTF8Encoding(true));
                return f;
            }
            catch (Exception ex) { Warn(Words.F("The table could not be saved: {0}", ex.Message)); return null; }
        }
    }
}
