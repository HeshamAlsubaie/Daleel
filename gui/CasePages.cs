using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace DaleelGui
{
    class ShowConverter : IValueConverter
    {
        public object Convert(object v, Type t, object p, CultureInfo c) { return SafeText.Show(v as string); }
        public object ConvertBack(object v, Type t, object p, CultureInfo c) { throw new NotSupportedException(); }
    }

    class RowTable
    {
        public readonly DataGrid Grid;
        public List<Row> Rows = new List<Row>();
        int sortCol = -1; bool desc;
        static readonly ShowConverter Display = new ShowConverter();

        public RowTable(DataGrid g, Action<Row> selected, Action<Row> star, Action cellChanged)
        {
            g.CopyingRowClipboardContent += (o, e) => {
                if (!e.IsColumnHeadersRow) return;
                for (int i = 0; i < e.ClipboardRowContent.Count; i++) { DataGridClipboardCellContent c = e.ClipboardRowContent[i]; var t = c.Content as TextBlock; if (t != null) e.ClipboardRowContent[i] = new DataGridClipboardCellContent(c.Item, c.Column, t.Text); }
            };
            Grid = g;
            g.SelectionChanged += (s, e) => selected(g.SelectedItem as Row);
            g.CurrentCellChanged += (s, e) => cellChanged();
            g.PreviewMouseLeftButtonUp += (s, e) => {
                var d = e.OriginalSource as DependencyObject;
                while (d != null && !(d is DataGridCell)) d = d is Visual ? VisualTreeHelper.GetParent(d) : null;
                var cell = d as DataGridCell;
                if (cell != null && cell.Column.DisplayIndex == 0 && cell.DataContext is Row) star((Row)cell.DataContext);
            };
            g.PreviewKeyDown += (s, e) => { if (e.Key == Key.B && Keyboard.Modifiers == ModifierKeys.Control && g.SelectedItem is Row) { star((Row)g.SelectedItem); e.Handled = true; } };
            g.Sorting += (s, e) => { e.Handled = true; Sort(e.Column); };
        }

        static int Index(DataGridColumn c) { object t = c.GetValue(FrameworkElement.TagProperty); return t is int ? (int)t : -1; }

        void Sort(DataGridColumn col)
        {
            int c = Index(col); if (c < 0) return;
            desc = c == sortCol && !desc; sortCol = c;
            var cmp = Comparer<string>.Create(Csv.Compare);
            Rows = (desc ? Rows.OrderByDescending(r => r.View[c], cmp) : Rows.OrderBy(r => r.View[c], cmp)).ToList();
            Grid.ItemsSource = Rows;
            foreach (DataGridColumn x in Grid.Columns) x.SortDirection = null;
            col.SortDirection = desc ? ListSortDirection.Descending : ListSortDirection.Ascending;
        }

        public void Set(string[] header, List<Row> rows)
        {
            Grid.ItemsSource = null; Grid.Columns.Clear(); sortCol = -1; desc = false; Rows = rows;
            Grid.Columns.Add(new DataGridTextColumn { Header = new TextBlock { Text = "\u2606", FontFamily = new FontFamily("Segoe UI Symbol, Arial Unicode MS") }, Binding = new Binding("Mark") { Mode = BindingMode.OneWay }, CanUserSort = false, CanUserReorder = false, FontFamily = new FontFamily("Segoe UI Symbol, Arial Unicode MS"), Width = 34 });
            for (int i = 0; i < header.Length; i++)
            {
                string path = "View[" + i + "]";
                var c = new DataGridTextColumn { Header = new TextBlock { Text = header[i], TextWrapping = TextWrapping.NoWrap }, SortMemberPath = path, CanUserSort = true,
                    Binding = new Binding(path) { Mode = BindingMode.OneTime, Converter = Display }, ClipboardContentBinding = new Binding(path) { Mode = BindingMode.OneTime } };
                c.SetValue(FrameworkElement.TagProperty, i);
                Grid.Columns.Add(c);
            }
            Grid.ItemsSource = Rows;
        }

        public string CurrentValue()
        {
            var r = Grid.CurrentCell.IsValid ? Grid.CurrentCell.Item as Row : null;
            int i = r == null || Grid.CurrentCell.Column == null ? -1 : Index(Grid.CurrentCell.Column);
            return i < 0 || i >= r.View.Length ? "" : r.View[i];
        }

        public void Select(Row r) { Grid.SelectedItem = r; Grid.ScrollIntoView(r); }
    }

    public partial class MainView
    {
        const int RowCap = 100000, HitsPerArtifact = 5000, TimelineCap = 500000, BarCount = 100;
        const string AllFiles = "*";
        RowTable results, events, marks;
        BookmarkStore store;
        Row current;
        string folder, pageName = "Collect";
        CancellationTokenSource loading, timeLoading;
        int pendingRow;
        bool keepQuery, settingTimeline;
        Timeline timeline;
        string timelineFolder;
        DateTime from, to, collected;
        DateTime[] pendingRange;
        DispatcherTimer noteTimer;
        Bookmark noteFor;

        static string N(int n) { return n.ToString("#,0", CultureInfo.InvariantCulture); }
        static string Count(int n, string one, string many) { return Words.Count(n, one, many); }
        static string T(DateTime d) { return d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }
        void Warn(string text) { Msg(text, MessageBoxButton.OK, MessageBoxImage.Warning); }

        void BuildCasePages()
        {
            results = new RowTable(Get<DataGrid>("Grid"), Select, ToggleMark, UpdateFind);
            events = new RowTable(Get<DataGrid>("TimelineGrid"), Select, ToggleMark, UpdateFind);
            marks = new RowTable(Get<DataGrid>("BookmarkGrid"), Select, ToggleMark, UpdateFind);
            foreach (string n in new[] { "Collect", "Machines", "Results", "Timeline", "Leads", "Detection", "Indicators", "Compare", "Bookmarks", "Report" }) { string p = n; Get<RadioButton>("Nav" + n).Checked += (s, e) => ShowPage(p); }

            Combo("RunBox").SelectionChanged += (s, e) => { var i = Combo("RunBox").SelectedItem as ComboBoxItem; if (i != null) OpenFolder((string)i.Tag); };
            Btn("OpenFolderBtn").Click += (s, e) => { string p = PickFolder("Choose a Daleel results folder"); if (p != null) LoadRuns(p); };
            Btn("ExploreBtn").Click += (s, e) => { if (folder != null) Process.Start("explorer.exe", "\"" + folder + "\""); };

            Get<ListBox>("FileList").SelectionChanged += (s, e) => { if (Get<ListBox>("FileList").SelectedItem == null) return; if (!keepQuery) Box("SearchBox").Text = ""; LoadRows(); };
            Btn("SearchBtn").Click += (s, e) => LoadRows();
            Btn("SearchAllBtn").Click += (s, e) => FindEverywhere(Box("SearchBox").Text);
            Btn("ClearBtn").Click += (s, e) => { Box("SearchBox").Text = ""; LoadRows(); };
            Box("SearchBox").KeyDown += (s, e) => { if (e.Key == Key.Enter) LoadRows(); };
            var saved = Combo("SavedBox");
            saved.Items.Add(new ComboBoxItem { Content = "Saved searches..." });
            foreach (SavedSearch x in SavedSearch.All) saved.Items.Add(new ComboBoxItem { Content = x.Name, Tag = x.Query, ToolTip = Words.F("Searches all artifacts for: {0}", x.Query) });
            saved.SelectedIndex = 0;
            saved.SelectionChanged += (s, e) => { var i = saved.SelectedItem as ComboBoxItem; if (i != null && i.Tag != null) { FindEverywhere((string)i.Tag); saved.SelectedIndex = 0; } };

            var preset = Combo("PresetBox");
            foreach (string x in new[] { "Custom period|0", "Full timeline|-1", "Last 24 hours of activity|1", "Last 7 days of activity|7", "Last 30 days of activity|30" })
                preset.Items.Add(new ComboBoxItem { Content = x.Split('|')[0], Tag = int.Parse(x.Split('|')[1], CultureInfo.InvariantCulture) });
            preset.SelectedIndex = 1;
            preset.SelectionChanged += (s, e) => {
                int d = (int)((ComboBoxItem)preset.SelectedItem).Tag;
                if (settingTimeline || d == 0 || timeline == null || timeline.Rows.Count == 0) return;
                DateTime last = timeline.LastPlausible(collected);
                if (d < 0) SetRange(timeline.Min, timeline.Max, 1); else SetRange(last.AddDays(-d), last, preset.SelectedIndex);
            };
            Combo("SourceBox").SelectionChanged += (s, e) => { if (!settingTimeline) DrawTimeline(); };
            Btn("ApplyBtn").Click += (s, e) => ApplyRange();
            foreach (string n in new[] { "FromBox", "ToBox", "TimelineSearch" }) Box(n).KeyDown += (s, e) => { if (e.Key == Key.Enter) ApplyRange(); };
            Btn("ZoomOutBtn").Click += (s, e) => {
                if (timeline == null || timeline.Rows.Count == 0) return;
                TimeSpan half = TimeSpan.FromSeconds(Math.Max(30, (to - from).TotalSeconds / 2));
                DateTime a = from - timeline.Min > half ? from - half : timeline.Min, b = timeline.Max - to > half ? to + half : timeline.Max;
                SetRange(a, b, a == timeline.Min && b == timeline.Max ? 1 : 0);
            };

            Btn("MarkBtn").Click += (s, e) => { if (current != null) ToggleMark(current); };
            Btn("NearBtn").Click += (s, e) => { DateTime t; if (current == null || !Row.TryTime((string)Btn("NearBtn").Tag, out t)) return; if (pageName == "Machines") MachinesAround(t); else GoTimeline(t.AddMinutes(-5), t.AddMinutes(5)); };
            Btn("FindBtn").Click += (s, e) => { if (pageName == "Machines") FindOnMachines((string)Btn("FindBtn").Tag); else FindEverywhere((string)Btn("FindBtn").Tag); };
            Btn("SourceBtn").Click += (s, e) => { if (current != null) OpenRow(current.File, current.Number); };
            noteTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(800) };
            noteTimer.Tick += (s, e) => { if (!FlushNote()) Warn("The note could not be saved. Check that the results folder can be written to."); };
            Box("NoteBox").TextChanged += (s, e) => { if (noteFor != null && noteFor.Note != Box("NoteBox").Text) { noteTimer.Stop(); noteTimer.Start(); } };
            Box("Detail").CommandBindings.Add(new CommandBinding(ApplicationCommands.Copy, (s, e) => {
                try { if (Box("Detail").SelectionLength > 0) Clipboard.SetText(SafeText.Unmark(Box("Detail").SelectedText)); } catch (System.Runtime.InteropServices.COMException) { }
                e.Handled = true;
            }));
            BuildLeadPages();
            BuildDetectPage();
            BuildIndicatorPage();
            BuildComparePage();
            BuildMachinePage();
            Select(null);
        }

        void ShowPage(string p)
        {
            FlushNote(); FlushReason(); FlushReport(); FlushCase();
            pageName = p;
            Show("PageCollect", p == "Collect"); Show("PageCase", p != "Collect");
            foreach (string n in new[] { "Machines", "Results", "Timeline", "Leads", "Detection", "Indicators", "Compare", "Bookmarks", "Report" }) Show("Page" + n, n == p);
            Show("RunRow", p != "Machines");
            ShowMachineRoom();
            if (p == "Collect") return;
            Txt("CaseTitle").Text = p;
            if (folder == null) LoadRuns(null);
            Select(null);
            if (p == "Machines") ShowMachines();
            if (p == "Timeline") RefreshTimeline();
            if (p == "Bookmarks") ShowMarks();
            if (p == "Leads") ShowLeads();
            if (p == "Detection") ShowDetect();
            if (p == "Indicators") ShowIndicators();
            if (p == "Compare") ShowCompare();
            if (p == "Report") ShowReport();
            if (p == "Results") { FlagRows(results.Rows); Select(results.Grid.SelectedItem as Row); }
        }

        void FlagRows(IEnumerable<Row> rows) { if (store != null) store.Flag(rows); }

        void Nav(string p) { if (pageName == p) ShowPage(p); else Get<RadioButton>("Nav" + p).IsChecked = true; }

        public void OpenRun(string dir) { LoadRuns(dir); Nav("Results"); }

        public void LoadRuns(string select)
        {
            var box = Combo("RunBox");
            if (select == null) select = folder;
            var dirs = new List<string>();
            string root = Box("OutBox").Text.Trim().Trim('"');
            try { if (Directory.Exists(root)) dirs = new DirectoryInfo(root).GetDirectories("Daleel_*").OrderByDescending(d => d.LastWriteTimeUtc).Select(d => d.FullName).ToList(); }
            catch (Exception ex) { Warn(Words.F("Could not list collections: {0}", ex.Message)); }
            if (select != null && !dirs.Contains(select, StringComparer.OrdinalIgnoreCase)) dirs.Insert(0, select);
            box.Items.Clear();
            foreach (string d in dirs) box.Items.Add(new ComboBoxItem { Content = Path.GetFileName(d.TrimEnd('\\')) + "    " + Path.GetDirectoryName(d), Tag = d });
            if (dirs.Count > 0) box.SelectedIndex = Math.Max(0, select == null ? 0 : dirs.FindIndex(d => string.Equals(d, select, StringComparison.OrdinalIgnoreCase)));
            else foreach (string n in new[] { "CountText", "TimelineCount", "BookmarkCount" }) Txt(n).Text = "No collections yet. Run one on the Collect page, or open another folder.";
        }

        string Label(string file)
        {
            string n = Path.GetFileNameWithoutExtension(file);
            ModuleInfo m = modules.FirstOrDefault(x => x.Key == n);
            return n == "00_Summary" ? "Summary" : n + ".csv" == RawCopier.Manifest ? "Raw file copies" : m != null ? m.Label : n;
        }

        void OpenFolder(string dir)
        {
            if (string.Equals(dir, folder, StringComparison.OrdinalIgnoreCase)) return;
            FlushNote(); FlushReason(); FlushReport();
            folder = dir; ResetCompare(); timeline = null; timelineFolder = null; pendingRange = null;
            store = new BookmarkStore(dir);
            if (store.Error != null) Warn(store.Error);
            OpenAnalystFiles(); OpenIndicators();
            UpdateMarkCount(); Select(null);
            LoadFiles(); OpenDetect();
            if (pageName == "Timeline") RefreshTimeline();
            if (pageName == "Bookmarks") ShowMarks();
            if (pageName == "Leads") ShowLeads();
            if (pageName == "Indicators") ShowIndicators();
            if (pageName == "Compare") ShowCompare();
            if (pageName == "Report") ShowReport();
        }

        void LoadFiles()
        {
            var list = Get<ListBox>("FileList"); list.Items.Clear();
            results.Set(new string[0], new List<Row>());
            string[] files;
            try { files = Directory.GetFiles(folder, "*.csv", SearchOption.AllDirectories); }
            catch (Exception ex) { Txt("CountText").Text = Words.F("Could not open this folder: {0}", ex.Message); return; }
            var hidden = new[] { "hashes_sha256.csv", Timeline.FileName };
            string raw = folder.TrimEnd('\\') + "\\" + RawCopier.Folder + "\\";
            var shown = files.Where(f => (!f.StartsWith(raw, StringComparison.OrdinalIgnoreCase) || f.Length == raw.Length + RawCopier.Manifest.Length) && !hidden.Contains(Path.GetFileName(f), StringComparer.OrdinalIgnoreCase) && !Path.GetFileName(f).StartsWith("analyst_", StringComparison.OrdinalIgnoreCase)).ToList();
            if (shown.Count == 0) { Txt("CountText").Text = "This folder has no artifact results."; return; }
            list.Items.Add(new ListBoxItem { Content = new TextBlock { Text = "All artifacts", FontWeight = FontWeights.SemiBold }, Tag = AllFiles });
            foreach (string g in Catalog.Groups)
            {
                var part = shown.Where(f => { ModuleInfo m = modules.FirstOrDefault(x => x.Key == Path.GetFileNameWithoutExtension(f)); return (m == null ? "Other" : m.Group) == g; }).OrderBy(Label, StringComparer.OrdinalIgnoreCase).ToList();
                if (part.Count == 0) continue;
                list.Items.Add(new ListBoxItem { Content = new TextBlock { Text = g, FontSize = 12 }, Foreground = Color("Blue"), IsEnabled = false, Padding = new Thickness(9, 10, 9, 2) });
                foreach (string f in part) list.Items.Add(new ListBoxItem { Content = new TextBlock { Text = Label(f) }, Tag = f, ToolTip = f.Substring(folder.TrimEnd('\\').Length + 1), Padding = new Thickness(18, 4, 9, 4) });
            }
            SelectFile(((ListBoxItem)list.Items[2]).Tag as string);
        }

        bool SelectFile(string file)
        {
            var list = Get<ListBox>("FileList");
            ListBoxItem i = list.Items.Cast<ListBoxItem>().FirstOrDefault(x => string.Equals(x.Tag as string, file, StringComparison.OrdinalIgnoreCase));
            if (i == null) return false;
            if (list.SelectedItem == i) LoadRows(); else list.SelectedItem = i;
            list.ScrollIntoView(i);
            return true;
        }

        async void LoadRows()
        {
            var item = Get<ListBox>("FileList").SelectedItem as ListBoxItem;
            if (item == null) return;
            if (loading != null) loading.Cancel();
            var mine = loading = new CancellationTokenSource();
            string file = (string)item.Tag, q = Box("SearchBox").Text.Trim(), name = file == AllFiles ? "" : Label(file);
            int want = pendingRow; pendingRow = 0;
            bool all = file == AllFiles;
            results.Set(new string[0], new List<Row>()); if (pageName == "Results") Select(null);
            if (all && q.Length < 2) { Txt("CountText").Text = "Type at least 2 characters, or pick a saved search, to search every artifact at once."; return; }
            Txt("CountText").Text = all ? "Searching all artifacts..." : "Loading...";
            var files = Get<ListBox>("FileList").Items.Cast<ListBoxItem>().Select(x => x.Tag as string).Where(x => x != null && x != AllFiles && Path.GetFileName(x) != "00_Summary.csv").Select(x => new KeyValuePair<string, string>(x, Label(x))).ToList();
            CsvPage p;
            try { p = await Task.Run(() => all ? Csv.SearchAll(files, q, HitsPerArtifact, mine.Token) : Csv.Load(file, name, q, RowCap, mine.Token)); }
            catch (OperationCanceledException) { return; }
            catch (Exception ex) { if (mine == loading) Txt("CountText").Text = Words.F("Could not read this file: {0}", ex.Message); return; }
            if (mine != loading) return;
            FlagRows(p.Rows);
            results.Set(p.Header, p.Rows);
            string t = all ? Words.F("{0} for \"{1}\" in {2} of {3} artifacts ({4} searched)", Count(p.Matched, "match", "matches"), SafeText.Show(q), p.Files, files.Count, Count(p.Total, "row", "rows"))
                : q == "" ? Count(p.Total, "row", "rows") : Words.F("{0} of {1} rows match", N(p.Matched), N(p.Total));
            if (p.Matched > p.Rows.Count) t += all ? ". " + Words.F("Showing up to {0} per artifact; open one artifact to see the rest.", N(HitsPerArtifact)) : ". " + Words.F("Showing the first {0}; sorting covers only these. Search checks every row.", N(p.Rows.Count));
            if (p.Problems.Count > 0) t += "\n" + Words.F("Not searched: {0}", string.Join("; ", p.Problems));
            if (want > 0)
            {
                Row r = p.Rows.FirstOrDefault(x => x.Number == want);
                if (r != null) results.Select(r); else t += "\n" + Words.F("Row {0} is after the rows shown here.", N(want));
            }
            Txt("CountText").Text = t;
        }

        public void FindEverywhere(string q)
        {
            keepQuery = true;
            try { Box("SearchBox").Text = q; Nav("Results"); if (!SelectFile(AllFiles)) Txt("CountText").Text = "Open a collection first."; }
            finally { keepQuery = false; }
        }

        void OpenRow(string file, int number)
        {
            if (folder == null || Outside(file)) { LoadRuns(Owner(file) ?? compareFolder); if (folder == null || Outside(file)) return; }
            Nav("Results"); Box("SearchBox").Text = ""; pendingRow = number;
            if (!SelectFile(file)) { pendingRow = 0; Warn(Words.F("The source file is no longer in this folder:\n{0}", file)); }
        }

        void Select(Row r)
        {
            FlushNote();
            current = r;
            noteFor = null;
            Box("Detail").Text = r == null ? "Select a row to see all of its fields." : string.Join("\r\n", r.Describe().Replace("\r\n", "\n").Split('\n').Select(SafeText.Show));
            Box("Detail").ScrollToHome();
            bool other = r != null && Outside(r.File);
            Btn("MarkBtn").IsEnabled = r != null && r.Number > 0 && !other && store != null && store.Error == null;
            int t = r == null || r.Number == 0 && r.Text == null || other && pageName != "Machines" ? -1 : r.TimeColumn();
            Btn("NearBtn").IsEnabled = t >= 0; Btn("NearBtn").Tag = t < 0 ? "" : r.Cells[t];
            Btn("NearBtn").Content = t < 0 ? "Timeline: 5 minutes around" : "Timeline: 5 minutes around" + " " + r.Cells[t].Substring(0, 19) + (r.Header[t] == "TimeUTC" || r.Header[t] == "TimestampUTC" ? "" : " (" + r.Header[t] + ")");
            Btn("MachineOpenBtn").IsEnabled = Btn("MachineRemoveBtn").IsEnabled = r != null && r.Artifact == "Machines";
            Show("SourceBtn", r != null && (r.Text != null || !ReferenceEquals(r.View, r.Cells)) && !Path.GetFileName(r.File).Equals(Timeline.FileName, StringComparison.OrdinalIgnoreCase));
            UpdateMark(); UpdateFind();
        }

        void UpdateMark()
        {
            Bookmark b = current == null || store == null ? null : store.Find(current);
            Btn("MarkBtn").Content = b == null ? "Bookmark" : "Remove bookmark";
            noteFor = null; Box("NoteBox").Text = b == null ? "" : b.Note; noteFor = b;
            Show("NotePanel", b != null);
        }

        void UpdateMarkCount() { int n = store == null ? 0 : store.Items.Count; Get<RadioButton>("NavBookmarks").Content = "Bookmarks" + (n == 0 ? "" : " (" + n + ")"); }

        void UpdateFind()
        {
            RowTable t = pageName == "Timeline" ? events : pageName == "Bookmarks" ? marks : pageName == "Leads" ? leadRows : pageName == "Indicators" ? iocRows : pageName == "Detection" ? detRows : pageName == "Compare" ? compareRows : pageName == "Machines" ? machineRows : results;
            string v = current == null || t == null ? "" : t.CurrentValue().Trim();
            string last = v.Substring(v.LastIndexOf('\\') + 1);
            if (last.Length > 1) v = last;
            bool ok = v.Length > 1 && v.Length <= 120;
            Btn("FindBtn").IsEnabled = ok; Btn("FindBtn").Tag = v;
            Btn("FindBtn").Content = ok ? Words.F("Find \"{0}\" everywhere", SafeText.Show(v.Length > 40 ? v.Substring(0, 40) + "..." : v)) : "Find everywhere";
        }

        void ToggleMark(Row r)
        {
            if (store == null || r.Number == 0 && r.Text == null) return;
            if (Outside(r.File)) { Warn("This row is in another collection. Open that collection to bookmark it."); return; }
            FlushNote();
            Bookmark b = store.Find(r);
            if (b != null && b.Note != "" && !Ask("Remove this bookmark and its note?")) return;
            try { if (b == null) store.Add(r); else store.Remove(b); }
            catch (Exception ex) { Warn(Words.F("The bookmark could not be saved: {0}", ex.Message)); return; }
            r.Marked = b == null;
            UpdateMarkCount();
            if (pageName == "Bookmarks") ShowMarks(); else UpdateMark();
        }

        bool FlushNote()
        {
            if (noteTimer != null) noteTimer.Stop();
            if (noteFor == null || store == null || noteFor.Note == Box("NoteBox").Text) return true;
            string old = noteFor.Note;
            noteFor.Note = Box("NoteBox").Text;
            try { store.Save(); return true; } catch (Exception) { noteFor.Note = old; return false; }
        }

        void ShowMarks()
        {
            var rows = store == null ? new List<Row>() : store.AsRows();
            marks.Set(new[] { "Time (UTC)", "Artifact", "Summary", "Note" }, rows);
            Select(null);
            if (store == null) return;
            Txt("BookmarkCount").Text = store.Error ?? (rows.Count == 0 ? "No bookmarks yet. In Results or Timeline, select the star beside a row, or press Ctrl+B." : Words.F("{0}, saved with this collection in {1}", Count(rows.Count, "bookmark", "bookmarks"), BookmarkStore.FileName));
        }

        public void GoTimeline(DateTime a, DateTime b) { pendingRange = new[] { a, b }; Nav("Timeline"); }

        async void RefreshTimeline()
        {
            if (folder == null) return;
            if (timelineFolder != folder)
            {
                if (timeLoading != null) timeLoading.Cancel();
                var mine = timeLoading = new CancellationTokenSource();
                timeline = null; ClearTimeline("Loading timeline...");
                string file;
                try { file = Directory.GetFiles(folder, Timeline.FileName, SearchOption.AllDirectories).OrderByDescending(f => new FileInfo(f).Length).FirstOrDefault(); }
                catch (Exception ex) { ClearTimeline(Words.F("Could not open this folder: {0}", ex.Message)); return; }
                if (file == null) { ClearTimeline("This collection has no timeline. Daleel writes one when a collection returns two or more artifacts with times."); return; }
                Timeline t;
                try { t = await Task.Run(() => Timeline.Load(file, TimelineCap, mine.Token)); }
                catch (OperationCanceledException) { return; }
                catch (Exception ex) { if (mine == timeLoading) ClearTimeline(Words.F("Could not read the timeline: {0}", ex.Message)); return; }
                if (mine != timeLoading) return;
                timeline = t; timelineFolder = folder; collected = File.GetLastWriteTimeUtc(file);
                from = t.Min; to = t.Max;
                settingTimeline = true;
                var src = Combo("SourceBox"); src.Items.Clear();
                src.Items.Add(new ComboBoxItem { Content = "All sources" });
                foreach (var x in t.Sources()) src.Items.Add(new ComboBoxItem { Content = x.Key + " (" + N(x.Value) + ")", Tag = x.Key });
                src.SelectedIndex = 0; Combo("PresetBox").SelectedIndex = 1;
                settingTimeline = false;
            }
            if (pendingRange != null)
            {
                DateTime[] r = pendingRange; pendingRange = null;
                settingTimeline = true; Combo("SourceBox").SelectedIndex = 0; Box("TimelineSearch").Text = ""; settingTimeline = false;
                SetRange(r[0], r[1], 0);
            }
            else DrawTimeline();
        }

        void ClearTimeline(string message)
        {
            events.Set(new string[0], new List<Row>());
            Get<Panel>("Bars").Children.Clear(); Txt("AxisFrom").Text = Txt("AxisTo").Text = "";
            Txt("TimelineCount").Text = message;
        }

        void SetRange(DateTime a, DateTime b, int preset)
        {
            from = a; to = b;
            settingTimeline = true; Combo("PresetBox").SelectedIndex = preset; settingTimeline = false;
            DrawTimeline();
        }

        void ApplyRange()
        {
            DateTime a, b;
            if (!Row.TryTime(Box("FromBox").Text.Trim(), out a) || !Row.TryTime(Box("ToBox").Text.Trim(), out b)) { Warn(Words.F("Enter both times in UTC like this: {0}", "2026-03-14 09:00:00")); return; }
            if (b < a) { Warn("The end time is before the start time."); return; }
            SetRange(a, b, a == from && b == to ? Combo("PresetBox").SelectedIndex : 0);
        }

        async void DrawTimeline()
        {
            Timeline t = timeline;
            if (t == null) return;
            if (t.Rows.Count == 0) { ClearTimeline("The timeline has no dated events."); return; }
            if (timeLoading != null) timeLoading.Cancel();
            var mine = timeLoading = new CancellationTokenSource();
            Box("FromBox").Text = T(from); Box("ToBox").Text = T(to);
            DateTime a = from, b = to;
            var item = Combo("SourceBox").SelectedItem as ComboBoxItem;
            string src = item == null ? null : item.Tag as string, q = Box("TimelineSearch").Text.Trim();
            var bins = new int[BarCount];
            List<Row> rows = await Task.Run(() => t.Filter(a, b, src, q, bins));
            if (mine != timeLoading || t != timeline) return;
            FlagRows(rows);
            events.Set(t.Header, rows);
            if (pageName == "Timeline") Select(null);
            var bars = Get<System.Windows.Controls.Primitives.UniformGrid>("Bars"); bars.Children.Clear(); bars.Columns = BarCount;
            int max = Math.Max(1, bins.Max());
            double step = ((b - a).TotalSeconds + 1) / BarCount;
            for (int i = 0; i < BarCount; i++)
            {
                DateTime x = a.AddSeconds(Math.Ceiling(i * step)), y = a.AddSeconds(Math.Max(Math.Ceiling(i * step), Math.Ceiling((i + 1) * step) - 1));
                var bar = new Button { Style = (Style)Window.FindResource("BarBtn"), Tag = bins[i] == 0 ? 0.0 : Math.Max(3.0, 80.0 * bins[i] / max), IsEnabled = bins[i] > 0, ToolTip = T(x) + " - " + T(y) + "\n" + Count(bins[i], "event", "events") + ". " + "Select to zoom in." };
                bar.Click += (s, e) => SetRange(x, y, 0);
                bars.Children.Add(bar);
            }
            Txt("AxisFrom").Text = T(a); Txt("AxisTo").Text = T(b);
            string c = Words.F("{0} of {1} events, UTC, oldest first. MFT and UsnJrnl are not part of the timeline.", N(rows.Count), N(t.Rows.Count));
            int skipped = t.Total - t.Undated - t.Rows.Count;
            if (skipped > 0) c += " " + Words.F("The oldest {0} events were not loaded.", N(skipped));
            if (t.Undated > 0) c += " " + Words.F("Events with an unreadable time that are not shown: {0}.", N(t.Undated));
            Txt("TimelineCount").Text = c;
        }
    }
}
