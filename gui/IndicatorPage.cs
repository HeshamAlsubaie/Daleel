using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Controls;

namespace DaleelGui
{
    public partial class MainView
    {
        static readonly string[] IocHeader = { "Indicator", "Type", "Artifact", "Time (UTC)", "Found in", "Value", "Row" };
        const string IocHelp = "Paste one item per line, or load a .txt or .csv file: hashes (SHA-256, SHA-1), IP addresses, domains, URLs, file names and paths. Forms such as hxxp and evil[.]com are understood. Nothing is looked up online.";
        RowTable iocRows;
        IndicatorSet iocSet; IocResult iocResult; CancellationTokenSource iocStop;
        string iocSaved = "", iocError; bool settingIoc;

        void BuildIndicatorPage()
        {
            iocRows = new RowTable(Get<DataGrid>("IocGrid"), Select, ToggleMark, UpdateFind);
            Btn("IocLoadBtn").Click += (s, e) => {
                var d = new Microsoft.Win32.OpenFileDialog { Filter = "Indicator lists|*.txt;*.csv;*.ioc|All files|*.*" };
                if (d.ShowDialog(Window) == true) LoadIndicators(d.FileName);
            };
            Btn("IocCheckBtn").Click += (s, e) => CheckIndicators();
            Combo("IocPick").SelectionChanged += (s, e) => { if (!settingIoc) DrawIndicators(); };
            Box("IocBox").TextChanged += (s, e) => { if (!settingIoc && iocResult != null) { iocResult = null; iocRows.Set(new string[0], new List<Row>()); FillIocPick(); Txt("IocCount").Text = "The list was changed. Select Check to search again."; } };
        }

        public void LoadIndicators(string path)
        {
            try
            {
                if (new FileInfo(path).Length > 50L << 20) { Warn("This file is larger than 50 MB. Split it into smaller lists."); return; }
                Box("IocBox").Text = File.ReadAllText(path);
                Txt("IocCount").Text = "List loaded. Select Check to search this collection.";
            }
            catch (Exception ex) { Warn(Words.F("The list could not be read: {0}", ex.Message)); }
        }

        string IocPath { get { return Path.Combine(folder, IndicatorSet.FileName); } }

        void OpenIndicators()
        {
            if (iocStop != null) iocStop.Cancel();
            iocResult = null; iocSet = null; iocSaved = ""; iocError = null; Btn("IocCheckBtn").IsEnabled = true;
            if (iocRows == null) return;
            iocRows.Set(new string[0], new List<Row>());
            try { if (File.Exists(IocPath)) { iocSaved = File.ReadAllText(IocPath); settingIoc = true; Box("IocBox").Text = iocSaved; settingIoc = false; } }
            catch (Exception ex) { iocError = ex.Message; Warn(Words.F("The saved indicator list could not be read: {0}", ex.Message)); }
            FillIocPick();
        }

        void ShowIndicators()
        {
            if (folder == null) { Txt("IocCount").Text = "No collections yet. Run one on the Collect page, or open another folder."; return; }
            if (iocResult == null) Txt("IocCount").Text = Box("IocBox").Text.Trim() == "" ? IocHelp : "Select Check to search this collection.";
        }

        List<KeyValuePair<string, string>> IocFiles() { return ArtifactFiles().Where(f => f.Key != "00_Summary").Select(f => new KeyValuePair<string, string>(f.Value, Label(f.Value))).ToList(); }

        public async void CheckIndicators()
        {
            if (folder == null) return;
            if (iocStop != null) iocStop.Cancel();
            string text = Box("IocBox").Text, dir = folder; var stop = iocStop = new CancellationTokenSource();
            if (text.Trim() == "") { Txt("IocCount").Text = IocHelp; return; }
            var files = IocFiles();
            Btn("IocCheckBtn").IsEnabled = false; iocResult = null; iocRows.Set(new string[0], new List<Row>()); FillIocPick();
            Txt("IocCount").Text = "Reading the list...";
            Action<string> progress = n => Window.Dispatcher.BeginInvoke(new Action(() => { if (!stop.IsCancellationRequested && iocResult == null) Txt("IocCount").Text = Words.F("Searching {0}...", n); }));
            IndicatorSet set = null; IocResult r = null;
            try { await Task.Run(() => { set = IndicatorSet.Parse(text); r = set.Check(files, progress, stop.Token); }); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) { Btn("IocCheckBtn").IsEnabled = true; Txt("IocCount").Text = Words.F("The check failed: {0}", ex.Message); } return; }
            if (stop.IsCancellationRequested || dir != folder) return;
            Btn("IocCheckBtn").IsEnabled = true;
            if (Box("IocBox").Text != text) { Txt("IocCount").Text = "The list was changed. Select Check to search again."; return; }
            iocSet = set; iocResult = r;
            if (iocError == null && text != iocSaved)
                try { File.WriteAllText(IocPath, text, new UTF8Encoding(false)); iocSaved = text; }
                catch (Exception ex) { Warn(Words.F("The list could not be saved with this collection, so the report will not include it: {0}", ex.Message)); }
            FillIocPick(); DrawIndicators();
        }

        void FillIocPick()
        {
            settingIoc = true;
            var box = Combo("IocPick"); box.Items.Clear();
            box.Items.Add(new ComboBoxItem { Content = "All matches" });
            if (iocResult != null) foreach (Indicator i in iocSet.Items.Where(x => x.Total > 0).OrderBy(x => x.Type).ThenBy(x => x.Value, StringComparer.Ordinal).Take(1000)) box.Items.Add(new ComboBoxItem { Content = SafeText.Show(i.Value) + " (" + N(i.Total) + ")", Tag = i });
            box.SelectedIndex = 0; box.IsEnabled = box.Items.Count > 1;
            settingIoc = false;
        }

        void DrawIndicators()
        {
            if (iocResult == null) return;
            var item = Combo("IocPick").SelectedItem as ComboBoxItem; var only = item == null ? null : item.Tag as Indicator;
            List<Row> rows = iocResult.Hits.Where(h => only == null || h.Indicator == only).Select(h => h.Row).Take(RowCap).ToList();
            FlagRows(rows); iocRows.Set(IocHeader, rows);
            if (pageName == "Indicators") Select(null);
            int found = iocSet.Items.Count(i => i.Total > 0), md5 = iocSet.Items.Count(i => i.Type == IocType.MD5);
            string t = iocSet.Items.Count == 0 ? "The list has no usable indicators." : Words.F("{0} of {1} found. Searched {2} in {3}. ", N(found), Count(iocSet.Items.Count, "indicator", "indicators"), Count(iocResult.Rows, "row", "rows"), Count(iocResult.Files, "artifact", "artifacts")) + iocSet.Describe() + ".";
            if (found == 0 && iocSet.Items.Count > 0) t += "\nNo match does not mean the computer is clean. Items may be renamed, or their artifact may not have been collected.";
            if (iocSet.Items.Any(i => i.Total > IndicatorSet.PerIndicator)) t += "\n" + Words.F("Only the first {0} rows are shown for each indicator.", IndicatorSet.PerIndicator);
            if (md5 > 0) t += "\n" + Words.F("{0} cannot be expected to match: Daleel records SHA-1 (Amcache) and SHA-256 (services, processes), not MD5.", Count(md5, "MD5 hash", "MD5 hashes"));
            if (iocSet.Unused.Count > 0) t += "\n" + Words.F("Lines not used: {0}. ", N(iocSet.Unused.Count)) + string.Join("; ", iocSet.Unused.Take(3).Select(SafeText.Show)) + (iocSet.Unused.Count > 3 ? "; ..." : "");
            if (iocResult.Problems.Count > 0) t += "\n" + Words.F("Not searched: {0}", string.Join("; ", iocResult.Problems));
            Txt("IocCount").Text = t; Txt("IocCount").ToolTip = iocSet.Unused.Count == 0 ? null : string.Join("\n", iocSet.Unused.Take(40).Select(SafeText.Show));
        }
    }
}
