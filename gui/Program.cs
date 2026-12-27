using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Interop;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using Forms = System.Windows.Forms;

[assembly: AssemblyTitle("Daleel - Windows Artifacts Collector (GUI)")]
[assembly: AssemblyProduct("Daleel")]
[assembly: AssemblyCompany("Hesham Alsubaie and Abdulaziz Alrowaydan")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Hesham Alsubaie and Abdulaziz Alrowaydan. MIT License.")]
[assembly: AssemblyVersion("1.10.0.0")]
[assembly: AssemblyFileVersion("1.10.0.0")]

namespace DaleelGui
{
    public static class Program
    {
        [STAThread]
        public static int Main()
        {
            var app = new Application();
            app.DispatcherUnhandledException += (s, e) => {
                MessageBox.Show(Words.F("Something went wrong:\n\n{0}", e.Exception.Message), "Daleel", MessageBoxButton.OK, MessageBoxImage.Error);
                e.Handled = true;
            };
            return app.Run(new MainView().Window);
        }
    }

    public partial class MainView
    {
        public readonly Window Window;
        readonly byte[] core;
        readonly List<ModuleInfo> modules;
        readonly Dictionary<string, CheckBox> boxes = new Dictionary<string, CheckBox>();
        readonly DispatcherTimer refresh;
        readonly bool admin;
        readonly string coreVersion;
        CollectionRun run;
        bool settingBook, closing;
        int finished, planned;

        T Get<T>(string name) where T : class
        {
            var x = Window.FindName(name) as T;
            if (x == null) throw new InvalidOperationException("Main.xaml has no " + typeof(T).Name + " named " + name);
            return x;
        }
        Button Btn(string n) { return Get<Button>(n); }
        TextBlock Txt(string n) { return Get<TextBlock>(n); }
        TextBox Box(string n) { return Get<TextBox>(n); }
        ComboBox Combo(string n) { return Get<ComboBox>(n); }
        MessageBoxResult Msg(string text, MessageBoxButton b, MessageBoxImage i) { return MessageBox.Show(Window, text, "Daleel", b, i, b == MessageBoxButton.YesNo ? MessageBoxResult.No : MessageBoxResult.OK); }
        bool Ask(string text) { return Msg(text, MessageBoxButton.YesNo, MessageBoxImage.Warning) == MessageBoxResult.Yes; }
        bool On(string radio) { return Get<RadioButton>(radio).IsChecked == true; }
        void Show(string n, bool visible) { Get<FrameworkElement>(n).Visibility = visible ? Visibility.Visible : Visibility.Collapsed; }
        Brush Color(string key) { return (Brush)Window.FindResource(key); }

        static Stream Resource(string name) { return typeof(MainView).Assembly.GetManifestResourceStream(name); }

        [DllImport("dwmapi.dll")]
        static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

        public MainView()
        {
            using (Stream s = Resource("Main.xaml")) Window = (Window)XamlReader.Load(s);
            using (Stream s = Resource("Daleel.ps1")) using (var m = new MemoryStream()) { s.CopyTo(m); core = m.ToArray(); }
            string text = new UTF8Encoding(false).GetString(core);
            modules = Catalog.Parse(text);
            var icon = new BitmapImage();
            using (Stream s = Resource("Logo.png")) { icon.BeginInit(); icon.CacheOption = BitmapCacheOption.OnLoad; icon.StreamSource = s; icon.EndInit(); }
            Window.Icon = icon; Get<Image>("Logo").Source = new CroppedBitmap(icon, new Int32Rect(28, 28, 200, 200));
            using (WindowsIdentity id = WindowsIdentity.GetCurrent()) admin = new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
            Txt("AdminText").Text = admin ? "Administrator" : "Not Administrator (limited)";
            Txt("AdminText").Foreground = Color(admin ? "Green" : "Amber");
            coreVersion = Regex.Match(text, @"\$script:Version\s*=\s*'([^']+)'").Groups[1].Value;
            Txt("VersionText").Text = "GUI v" + typeof(MainView).Assembly.GetName().Version.ToString(3) + "\nCore v" + coreVersion;

            refresh = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(300) };
            refresh.Tick += (s, e) => { refresh.Stop(); Refresh(); };

            BuildCollectPage();
            BuildCasePages();
            BuildKit();
            Window.SourceInitialized += (s, e) => { try { int on = 1; DwmSetWindowAttribute(new WindowInteropHelper(Window).Handle, 20, ref on, 4); } catch { } };
            Window.Closing += OnClosing;
            Refresh();
        }

        void BuildCollectPage()
        {
            Box("OutBox").Text = Path.Combine(Home, "Daleel_Output");
            foreach (string s in new[] { "Default|-1", "Last 24 hours|1", "Last 7 days|7", "Last 30 days|30", "Last 90 days|90", "All|0" })
                Combo("DaysBox").Items.Add(new ComboBoxItem { Content = s.Split('|')[0], Tag = int.Parse(s.Split('|')[1]) });
            foreach (int n in new[] { 5000, 20000, 100000, 1000000 })
                Combo("MaxBox").Items.Add(new ComboBoxItem { Content = n.ToString("#,0", System.Globalization.CultureInfo.InvariantCulture), Tag = n });
            Combo("DaysBox").SelectedIndex = 0; Combo("MaxBox").SelectedIndex = 0;

            foreach (string g in Catalog.Groups)
            {
                List<ModuleInfo> list = modules.Where(m => m.Group == g).ToList();
                if (list.Count == 0) continue;
                var p = new StackPanel { Width = 225, Margin = new Thickness(0, 0, 12, 12) };
                p.Children.Add(new TextBlock { Text = g, Foreground = Color("Blue"), FontSize = 12, FontWeight = FontWeights.SemiBold, Margin = new Thickness(0, 0, 0, 4) });
                foreach (ModuleInfo m in list)
                {
                    var c = new CheckBox { Content = m.Label, ToolTip = m.Desc };
                    c.Checked += ModuleChanged; c.Unchecked += ModuleChanged;
                    boxes[m.Key] = c; p.Children.Add(c);
                }
                Get<WrapPanel>("ModulePanel").Children.Add(p);
            }
            foreach (Playbook b in Catalog.Playbooks)
            {
                var sp = new StackPanel { Width = 172 };
                sp.Children.Add(new TextBlock { Text = b.Name, FontWeight = FontWeights.SemiBold });
                sp.Children.Add(new TextBlock { Text = b.Hint, FontSize = 12, Foreground = Color("Dim") });
                var r = new RadioButton { Style = (Style)Window.FindResource("Pick"), GroupName = "book", Content = sp, Tag = b };
                System.Windows.Automation.AutomationProperties.SetName(r, b.Name);
                r.Checked += (s, e) => ApplyBook((Playbook)((RadioButton)s).Tag);
                Get<WrapPanel>("Books").Children.Add(r);
            }
            ((RadioButton)Get<WrapPanel>("Books").Children[0]).IsChecked = true;

            foreach (string n in new[] { "ModeLive", "ModeImage", "ModeFile" }) Get<RadioButton>(n).Checked += (s, e) => { Box("PathBox").Text = ""; Refresh(); };
            foreach (string n in new[] { "PathBox", "OutBox" }) Box(n).TextChanged += (s, e) => { refresh.Stop(); refresh.Start(); };
            foreach (string n in new[] { "DaysBox", "MaxBox" }) Combo(n).SelectionChanged += (s, e) => Refresh();
            foreach (string n in new[] { "HashBox", "AllEventsBox", "RawBox", "VerifyBox" }) Get<CheckBox>(n).Click += (s, e) => Refresh();
            Btn("ModulesToggle").Click += (s, e) => { Show("ModulePanel", Get<WrapPanel>("ModulePanel").Visibility != Visibility.Visible); Refresh(); };
            Btn("BrowseFolder").Click += (s, e) => { string p = PickFolder("Choose the evidence folder or mounted drive"); if (p != null) Box("PathBox").Text = p; };
            Btn("BrowseOut").Click += (s, e) => { string p = PickFolder("Choose where to save results"); if (p != null) Box("OutBox").Text = p; };
            Btn("BrowseFile").Click += (s, e) => {
                var d = new Microsoft.Win32.OpenFileDialog { Multiselect = On("ModeFile"), Filter = (On("ModeImage") ? "Disk images|*.e01;*.ad1;*.dd;*.raw;*.img;*.001;*.vhd;*.vhdx;*.iso|" : "") + "All files|*.*" };
                if (d.ShowDialog(Window) == true) Box("PathBox").Text = string.Join(" | ", d.FileNames);
            };
            Btn("CopyBtn").Click += (s, e) => { try { Clipboard.SetText(Box("CommandBox").Text); } catch (COMException) { Warn("The clipboard is in use. Try again."); } };
            Btn("CleanBtn").Click += async (s, e) => {
                if (!Ask("This unloads registry hives left by a Daleel run that did not finish.\n\nIs every other Daleel window closed?")) return;
                Btn("CleanBtn").IsEnabled = false;
                List<string> left = await Task.Run(() => Cleanup.UnloadHives());
                Btn("CleanBtn").IsEnabled = true;
                if (left.Count > 0) Warn(Words.F("Still loaded: {0}\n\nClose programs that use them (such as Registry Editor), or restart Windows.", string.Join(", ", left)));
                Refresh();
            };
            Btn("RunBtn").Click += (s, e) => StartRun();
            Btn("StopStageBtn").Click += (s, e) => { if (run == null) return; run.StopAfterStage(); Btn("StopStageBtn").IsEnabled = false; Txt("StatusText").Text += " " + "(stopping after this stage)"; };
            Btn("StopNowBtn").Click += (s, e) => {
                if (run == null || !Ask("Results from the current stage will be lost. Finished stages are kept.\n\nStop now?")) return;
                StopNow();
            };
            Btn("OpenResults").Click += (s, e) => { OpenRun((string)Btn("OpenResults").Tag); };
        }

        string PickFolder(string title)
        {
            using (var d = new Forms.FolderBrowserDialog { Description = title })
                return d.ShowDialog() == Forms.DialogResult.OK ? d.SelectedPath : null;
        }

        void ApplyBook(Playbook b)
        {
            settingBook = true;
            foreach (var kv in boxes) kv.Value.IsChecked = b.Modules == null || b.Modules.Contains(kv.Key);
            settingBook = false;
            Refresh();
        }

        void ModuleChanged(object s, RoutedEventArgs e)
        {
            if (settingBook) return;
            foreach (RadioButton r in Get<WrapPanel>("Books").Children) r.IsChecked = false;
            Refresh();
        }

        static string CleanPath(string p)
        {
            p = p.Trim().Trim('"').Trim();
            if (p == "") return p;
            if (p.Length == 1 && char.IsLetter(p[0])) p += ":";
            if (p.Length == 2 && p[1] == ':') p += "\\";
            try { return Path.GetFullPath(p); } catch { return p; }
        }

        public CollectOptions ReadOptions()
        {
            var o = new CollectOptions { Mode = On("ModeLive") ? SourceMode.Live : On("ModeImage") ? SourceMode.Image : SourceMode.File };
            if (o.Mode != SourceMode.Live)
            {
                IEnumerable<string> parts = o.Mode == SourceMode.File ? Box("PathBox").Text.Split('|') : new[] { Box("PathBox").Text };
                o.Paths = parts.Select(CleanPath).Where(p => p != "").ToList();
            }
            if (o.Mode != SourceMode.File)
                o.Modules = modules.Where(m => (o.Mode == SourceMode.Live ? m.Live : m.Image) && boxes[m.Key].IsChecked == true).Select(m => m.Key).ToList();
            o.Days = (int)((ComboBoxItem)Combo("DaysBox").SelectedItem).Tag;
            o.MaxEvents = (int)((ComboBoxItem)Combo("MaxBox").SelectedItem).Tag;
            o.Hash = Get<CheckBox>("HashBox").IsChecked == true;
            o.AllEvents = Get<CheckBox>("AllEventsBox").IsChecked == true;
            o.RawCopies = Get<CheckBox>("RawBox").IsChecked == true;
            o.VerifyImage = o.Direct && !o.Ad1 && Get<CheckBox>("VerifyBox").IsChecked == true;
            string outDir = Box("OutBox").Text.Trim().Trim('"');
            o.OutputRoot = outDir.Length > 2 && Path.IsPathRooted(outDir) ? CleanPath(outDir) : "";
            o.TempOnOutput = kit != null && o.Mode == SourceMode.Live && o.OutputRoot != "" && !Preflight.IsInside(o.OutputRoot, Path.GetPathRoot(Environment.SystemDirectory));
            o.KitRecord = kitState;
            return o;
        }

        bool Refresh()
        {
            if (run != null || refresh == null || Combo("MaxBox").SelectedItem == null) return false;
            CollectOptions o = ReadOptions();
            bool file = o.Mode == SourceMode.File;
            Show("PathRow", o.Mode != SourceMode.Live); Show("BookCard", !file); Show("DaysRow", !file); Show("AllEventsBox", file); Show("HashBox", !file); Show("RawBox", o.Mode == SourceMode.Live); Show("VerifyBox", o.Direct && !o.Ad1);
            Txt("ModeHint").Text = o.Mode == SourceMode.Live ? "Examines this computer. Any live collection leaves small traces on it."
                : file ? "Files or a folder exported with FTK or a similar tool, or an AD1 image of selected files. Each file type is detected automatically. Separate several paths with |"
                : "An image file (E01, AD1, DD, RAW, IMG, 001, VHD, VHDX), a mounted image drive (F:\\), or a KAPE folder that contains Windows\\System32\\config.";
            foreach (ModuleInfo m in modules) boxes[m.Key].IsEnabled = o.Mode == SourceMode.Live ? m.Live : m.Image;
            bool open = Get<WrapPanel>("ModulePanel").Visibility == Visibility.Visible;
            Btn("ModulesToggle").Content = open ? Words.F("Hide modules ({0} selected)", o.Modules.Count) : Words.F("Choose modules ({0} selected)", o.Modules.Count);

            List<Check> checks = Preflight.Run(o, admin, Path.GetPathRoot(Environment.SystemDirectory));
            var p = Get<StackPanel>("Checks"); p.Children.Clear();
            foreach (Check c in checks)
            {
                Brush color = Color(c.Level == CheckLevel.Ok ? "Green" : c.Level == CheckLevel.Warn ? "Amber" : "Red");
                var row = new DockPanel { Margin = new Thickness(0, 2, 0, 2) };
                row.Children.Add(new TextBlock { Text = c.Level == CheckLevel.Ok ? "\u2713" : c.Level == CheckLevel.Warn ? "!" : "\u2715", FontFamily = new FontFamily("Segoe UI Symbol, Arial Unicode MS"), Width = 20, Foreground = color });
                row.Children.Add(new TextBlock { Text = c.Text, Foreground = color });
                p.Children.Add(row);
            }
            Show("CleanBtn", admin && Cleanup.LoadedHives().Count > 0);
            string dest = o.OutputRoot == "" ? "OUTPUT" : o.OutputRoot;
            Box("CommandBox").Text = string.Join("\r\n\r\n", CommandBuilder.Plan(o).Select(s => CommandBuilder.Build(".\\Daleel.ps1", o, s, Path.Combine(dest, s.Folder))));
            bool ok = checks.All(c => c.Level != CheckLevel.Block);
            Btn("RunBtn").IsEnabled = ok; Btn("CopyBtn").IsEnabled = Box("CommandBox").Text != "";
            return ok;
        }

        public async void StartRun()
        {
            if (!Refresh()) return;
            CollectOptions o = ReadOptions();
            run = new CollectionRun(core, o);
            finished = 0; planned = o.Modules.Count;
            var bar = Get<ProgressBar>("Bar");
            bar.Value = 0; bar.Maximum = Math.Max(1, planned); bar.IsIndeterminate = o.Mode == SourceMode.File;
            Get<ListBox>("LogList").Items.Clear();
            Show("ProgressCard", true); Show("OpenResults", false);
            Get<StackPanel>("SetupPanel").IsEnabled = false;
            Btn("RunBtn").IsEnabled = false; Btn("StopNowBtn").IsEnabled = true; Btn("KitBtn").IsEnabled = false; Btn("StopStageBtn").IsEnabled = run.Stages.Count > 1;
            Txt("StatusText").Text = "Starting..."; Txt("StatusText").Foreground = Color("Text");
            Get<Border>("ProgressCard").BringIntoView();
            CollectionRun r = run;
            r.Line += l => Window.Dispatcher.BeginInvoke(new Action(() => OnLine(l)));
            r.StageStarted += s => Window.Dispatcher.BeginInvoke(new Action(() => {
                Txt("StatusText").Text = Words.F("Stage {0} of {1}: {2}", r.Stages.IndexOf(s) + 1, r.Stages.Count, s.Name);
                if (s == r.Stages.Last()) Btn("StopStageBtn").IsEnabled = false;
            }));
            string status = await Task.Run(() => r.Execute());
            await Window.Dispatcher.InvokeAsync(() => { }, DispatcherPriority.Background);
            run = null;
            bar.IsIndeterminate = false; bar.Value = status == "Completed" ? bar.Maximum : bar.Value;
            Txt("StatusText").Text = status == "Completed" ? (r.Problems == 0 ? "Completed" : Words.F("Completed with {0} error(s). Check the red lines below.", r.Problems))
                : status == "Stopped" ? "Stopped. Finished stages were kept." : "Did not finish. Check the messages below.";
            Txt("StatusText").Foreground = Color(status == "Completed" && r.Problems == 0 ? "Green" : status == "Failed" ? "Red" : "Amber");
            Get<StackPanel>("SetupPanel").IsEnabled = true; Btn("StopNowBtn").IsEnabled = false; Btn("StopStageBtn").IsEnabled = false;
            if (r.Folder != null && Directory.Exists(r.Folder) && Directory.GetFiles(r.Folder, "*.csv", SearchOption.AllDirectories).Length > 0) { Btn("OpenResults").Tag = r.Folder; Show("OpenResults", true); }
            Btn("KitBtn").IsEnabled = true; Refresh();
            if (closing) Window.Close();
        }

        void OnLine(EngineLine l)
        {
            var list = Get<ListBox>("LogList");
            if (list.Items.Count > 3000) list.Items.RemoveAt(0);
            var item = new ListBoxItem { Content = new TextBlock { Text = l.Text }, Padding = new Thickness(8, 1, 8, 1),
                Foreground = Color(l.Kind == LineKind.Ok ? "Green" : l.Kind == LineKind.Warn ? "Amber" : l.Kind == LineKind.Error ? "Red" : l.Kind == LineKind.Head ? "Blue" : "Dim") };
            list.Items.Add(item); list.ScrollIntoView(item);
            if (l.Finished != null && run != null && run.Options.Modules.Contains(l.Finished)) Get<ProgressBar>("Bar").Value = ++finished;
        }

        void StopNow()
        {
            CollectionRun r = run; if (r == null) return;
            Btn("StopNowBtn").IsEnabled = false; Btn("StopStageBtn").IsEnabled = false;
            Txt("StatusText").Text = "Stopping and cleaning up...";
            Task.Run(() => r.StopNow());
        }

        void OnClosing(object s, System.ComponentModel.CancelEventArgs e)
        {
            bool saved = FlushNote(); saved &= FlushReason(); saved &= FlushReport(); saved &= FlushCase();
            if (kitStop != null) kitStop.Cancel();
            if (!saved && !Ask("Your last note or report text could not be saved. Close anyway?")) { e.Cancel = true; return; }
            if (run == null) return;
            e.Cancel = true;
            if (closing || !Ask("A collection is running. Stop it, clean up and close?")) return;
            closing = true;
            if (run == null) Window.Dispatcher.BeginInvoke(new Action(Window.Close)); else StopNow();
        }
    }
}
