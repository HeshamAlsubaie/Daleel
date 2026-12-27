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

namespace DaleelGui
{
    public partial class MainView
    {
        static readonly string[] CompareHeader = { "Difference", "Artifact", "Item", "This collection", "Other collection" };
        RowTable compareRows;
        CompareResult compared; string compareFolder; CancellationTokenSource compareStop;
        bool settingCompare;

        static string KindText(Difference d) { return d == Difference.OnlyHere ? "Only in this collection" : d == Difference.OnlyOther ? "Only in the other" : d == Difference.Changed ? "Different details" : "Same in both"; }

        void BuildComparePage()
        {
            compareRows = new RowTable(Get<DataGrid>("CompareGrid"), Select, ToggleMark, UpdateFind);
            var k = Combo("CompareKind");
            k.Items.Add(new ComboBoxItem { Content = "All differences" });
            foreach (Difference d in Enum.GetValues(typeof(Difference))) k.Items.Add(new ComboBoxItem { Content = KindText(d), Tag = d });
            k.SelectedIndex = 0;
            k.SelectionChanged += (s, e) => { if (!settingCompare) DrawCompare(); };
            Combo("CompareArtifact").SelectionChanged += (s, e) => { if (!settingCompare) DrawCompare(); };
            Combo("CompareBox").SelectionChanged += (s, e) => { var i = Combo("CompareBox").SelectedItem as ComboBoxItem; if (!settingCompare && i != null) CompareWith(i.Tag as string); };
            Btn("CompareFolderBtn").Click += (s, e) => { string p = PickFolder("Choose a Daleel results folder"); if (p != null) CompareWith(p); };
            Btn("CompareSaveBtn").Click += (s, e) => SaveCompare();
        }

        bool Outside(string file) { return folder != null && !file.StartsWith(folder.TrimEnd('\\') + "\\", StringComparison.OrdinalIgnoreCase); }

        void ResetCompare()
        {
            if (compareStop != null) compareStop.Cancel();
            compared = null; Btn("CompareSaveBtn").IsEnabled = false;
            if (compareRows != null) compareRows.Set(new string[0], new List<Row>());
        }

        void ShowCompare()
        {
            if (folder == null) { Txt("CompareCount").Text = "No collections yet. Run one on the Collect page, or open another folder."; return; }
            FillCompareBox();
            if (compared == null) Txt("CompareCount").Text = "Choose a second collection. Use a clean computer to see what is unusual here, an earlier collection to see what changed, or another affected computer to see what they share.";
        }

        void FillCompareBox()
        {
            settingCompare = true;
            var box = Combo("CompareBox"); box.Items.Clear();
            box.Items.Add(new ComboBoxItem { Content = "Choose a collection..." });
            var dirs = Combo("RunBox").Items.Cast<ComboBoxItem>().Select(i => (string)i.Tag).Where(d => !string.Equals(d, folder, StringComparison.OrdinalIgnoreCase)).ToList();
            if (compared != null && !dirs.Contains(compareFolder, StringComparer.OrdinalIgnoreCase)) dirs.Insert(0, compareFolder);
            foreach (string d in dirs) box.Items.Add(new ComboBoxItem { Content = Path.GetFileName(d.TrimEnd('\\')) + "    " + Path.GetDirectoryName(d), Tag = d });
            box.SelectedIndex = compared == null ? 0 : 1 + dirs.FindIndex(d => string.Equals(d, compareFolder, StringComparison.OrdinalIgnoreCase));
            settingCompare = false;
        }

        static Dictionary<string, string> FilesIn(string dir)
        {
            var d = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string p in Directory.GetFiles(dir, "*.csv", SearchOption.AllDirectories)) { string k = Path.GetFileNameWithoutExtension(p); if (p.IndexOf("\\" + RawCopier.Folder + "\\", StringComparison.OrdinalIgnoreCase) < 0 && !d.ContainsKey(k)) d[k] = p; }
            return d;
        }

        public async void CompareWith(string dir)
        {
            ResetCompare(); Select(null);
            if (dir == null || folder == null) { ShowCompare(); return; }
            dir = dir.TrimEnd('\\');
            if (string.Equals(dir, folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)) { ShowCompare(); Txt("CompareCount").Text = "This is the collection that is already open. Choose a different one."; return; }
            string mine = folder; var stop = compareStop = new CancellationTokenSource();
            Txt("CompareCount").Text = "Comparing...";
            CompareResult r;
            try { r = await Task.Run(() => Comparer2.Run(FilesIn(mine), FilesIn(dir), Label, stop.Token)); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { if (!stop.IsCancellationRequested) Txt("CompareCount").Text = Words.F("The collections could not be compared: {0}", ex.Message); return; }
            if (stop.IsCancellationRequested || mine != folder) return;
            compared = r; compareFolder = dir;
            FillCompareBox();
            settingCompare = true;
            var a = Combo("CompareArtifact"); a.Items.Clear();
            a.Items.Add(new ComboBoxItem { Content = "All artifacts" });
            foreach (string n in r.Compared) a.Items.Add(new ComboBoxItem { Content = n, Tag = n });
            a.SelectedIndex = 0; Combo("CompareKind").SelectedIndex = 0;
            settingCompare = false;
            DrawCompare();
        }

        List<CompareItem> Picked()
        {
            var k = Combo("CompareKind").SelectedItem as ComboBoxItem; var a = Combo("CompareArtifact").SelectedItem as ComboBoxItem;
            object kind = k == null ? null : k.Tag; string art = a == null ? null : a.Tag as string;
            return compared.Items.Where(i => (kind == null ? i.Kind != Difference.Same : i.Kind == (Difference)kind) && (art == null || i.Artifact == art)).ToList();
        }

        void DrawCompare()
        {
            if (compared == null) return;
            CompareResult r = compared;
            List<CompareItem> items = Picked();
            var rows = items.Take(RowCap).Select(i => new Row { File = i.Row.File, Artifact = i.Row.Artifact, Number = i.Row.Number, Header = i.Row.Header, Cells = i.Row.Cells,
                View = new[] { KindText(i.Kind), i.Artifact, i.Item, i.Here == "found" ? "found" : i.Here, i.Other == "found" ? "found" : i.Other } }).ToList();
            FlagRows(rows);
            compareRows.Set(CompareHeader, rows);
            if (pageName == "Compare") Select(null);
            string none = "unknown computer", t = Words.F("This: {0}. Other: {1}.", r.HereName == "" ? none : r.HereName, r.OtherName == "" ? none : r.OtherName);
            t += " " + string.Join(", ", Enum.GetValues(typeof(Difference)).Cast<Difference>().Select(d => KindText(d) + ": " + N(r.Items.Count(i => i.Kind == d)))) + ".";
            if (items.Count > rows.Count) t += " " + Words.F("Showing the first {0} of {1} rows.", N(rows.Count), N(items.Count));
            t += "\n" + "A difference is not proof of an attack. Windows keeps only part of its history, and versions differ between computers.";
            if (r.Compared.Count == 0) t += "\n" + "Nothing could be compared, because the two collections share no artifacts.";
            if (r.MissingHere.Count > 0) t += "\n" + Words.F("Not compared, no results in this collection: {0}", string.Join(", ", r.MissingHere));
            if (r.MissingOther.Count > 0) t += "\n" + Words.F("Not compared, no results in the other: {0}", string.Join(", ", r.MissingOther));
            if (r.Problems.Count > 0) t += "\n" + Words.F("Not compared: {0}", string.Join("; ", r.Problems));
            Txt("CompareCount").Text = t;
            Btn("CompareSaveBtn").IsEnabled = items.Count > 0;
        }

        void SaveCompare()
        {
            if (compared == null || folder == null) return;
            string p = Path.Combine(folder, "analyst_compare_" + DateTime.UtcNow.ToString("yyyyMMdd_HHmmss", CultureInfo.InvariantCulture)), f = p + ".csv";
            for (int i = 2; File.Exists(f); i++) f = p + "_" + i + ".csv";
            try
            {
                var lines = new List<string> { Csv.Line(new[] { "Difference", "Artifact", "Item", "ThisCollection", "OtherCollection", "SourceFile", "SourceRow", "ThisFolder", "OtherFolder" }) };
                lines.AddRange(Picked().Select(i => Csv.Line(new[] { KindText(i.Kind), i.Artifact, i.Item, i.Here, i.Other, i.Row.File, i.Row.Number.ToString(CultureInfo.InvariantCulture), folder, compareFolder })));
                File.WriteAllLines(f, lines, new UTF8Encoding(true));
                Msg(Words.F("Saved {0}.", Path.GetFileName(f)), MessageBoxButton.OK, MessageBoxImage.Information);
            }
            catch (Exception ex) { Warn(Words.F("The comparison could not be saved: {0}", ex.Message)); }
        }
    }
}
