using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Controls;

namespace DaleelGui
{
    public partial class MainView
    {
        static readonly string[] SigmaView = { "Level", "Rule", "TimeUTC", "Log", "EventId", "Details" }, YaraView = { "Rule", "Description", "File", "Strings", "SHA256" };
        RowTable detRows; string sigmaRules, yaraRules, sigmaLogs, yaraTarget; CancellationTokenSource detStop; bool settingDet;

        void BuildDetectPage()
        {
            string home = Path.Combine(Home, "Rules"); sigmaRules = Path.Combine(home, "Sigma"); yaraRules = Path.Combine(home, "Yara");
            detRows = new RowTable(Get<DataGrid>("DetGrid"), Select, ToggleMark, UpdateFind);
            Btn("SigmaRulesBtn").Click += (s, e) => { string p = PickFolder("Choose the folder with Sigma rules (.yml)"); if (p != null) { sigmaRules = p; DescribeDetect(); } };
            Btn("YaraRulesBtn").Click += (s, e) => { string p = PickFolder("Choose the folder with yara64.exe and .yar files"); if (p != null) { yaraRules = p; DescribeDetect(); } };
            Btn("SigmaLogsBtn").Click += (s, e) => { string p = PickFolder("Choose a folder with .evtx files"); if (p != null) { sigmaLogs = p; DescribeDetect(); } };
            Btn("YaraTargetBtn").Click += (s, e) => { string p = PickFolder("Choose the folder to scan"); if (p != null) { yaraTarget = p; DescribeDetect(); } };
            Btn("SigmaRunBtn").Click += (s, e) => RunDetect(true);
            Btn("YaraRunBtn").Click += (s, e) => RunDetect(false);
            Btn("DetStopBtn").Click += (s, e) => { if (detStop != null) { detStop.Cancel(); Btn("DetStopBtn").IsEnabled = false; } };
            foreach (string x in new[] { "Sigma matches", "YARA matches", "Sigma run details", "YARA run details" }) Combo("DetPick").Items.Add(new ComboBoxItem { Content = x });
            Combo("DetPick").SelectedIndex = 0;
            Combo("DetPick").SelectionChanged += (s, e) => { if (!settingDet) DrawDetect(); };
        }

        void OpenDetect() { sigmaLogs = null; yaraTarget = null; if (detRows != null && pageName == "Detection") ShowDetect(); }

        public void SetDetect(string sigma, string yara, string logs, string target) { sigmaRules = sigma ?? sigmaRules; yaraRules = yara ?? yaraRules; sigmaLogs = logs; yaraTarget = target; DescribeDetect(); }

        void DescribeDetect()
        {
            bool busy = detStop != null, s = Directory.Exists(sigmaRules), y = Directory.Exists(yaraRules), exe = Detect.FindYara(yaraRules) != null, open = folder != null;
            Txt("SigmaRulesText").Text = "Rules: " + sigmaRules + (s ? "" : "\nThis folder does not exist yet. Download a rule package from SigmaHQ on GitHub, extract it there, or choose another folder.");
            Txt("YaraRulesText").Text = "Rules: " + yaraRules + (!y ? "\nThis folder does not exist yet. Put yara64.exe and your .yar files there, or choose another folder." : exe ? "" : "\nyara64.exe is not in this folder. Download it from the YARA project on GitHub.");
            if (!open) { Txt("SigmaFromText").Text = Txt("YaraFromText").Text = "No collections yet. Run one on the Collect page, or open another folder."; }
            else
            {
                string raw = Path.Combine(folder, RawCopier.Folder); bool kept = false;
                try { kept = Directory.Exists(raw) && Directory.GetDirectories(raw).Any(d => { string l = Path.Combine(d, @"Windows\System32\winevt\Logs"); return Directory.Exists(l) && Directory.EnumerateFiles(l, "*.evtx").Any(); }); } catch (IOException) { } catch (UnauthorizedAccessException) { }
                Txt("SigmaFromText").Text = "Events: " + (sigmaLogs ?? (kept ? "original logs kept with this collection" : ArtifactFiles().ContainsKey("EventLogs") ? "event table only, so many rules cannot be decided. For a full check, choose a folder with .evtx files." : "none in this collection. Choose a folder with .evtx files."));
                Txt("YaraFromText").Text = "Scan: " + (yaraTarget ?? (Directory.Exists(raw) ? "original files kept with this collection" : "no original files were kept. Choose a folder to scan."));
                Btn("YaraRunBtn").IsEnabled = !busy && y && exe && (yaraTarget != null || Directory.Exists(raw));
            }
            Btn("SigmaRunBtn").IsEnabled = !busy && s && open; if (!open) Btn("YaraRunBtn").IsEnabled = false;
            foreach (string b in new[] { "SigmaRulesBtn", "SigmaLogsBtn", "YaraRulesBtn", "YaraTargetBtn" }) Btn(b).IsEnabled = !busy;
            Show("DetStopBtn", busy);
        }

        void ShowDetect() { DescribeDetect(); DrawDetect(); }

        void DrawDetect()
        {
            int k = Combo("DetPick").SelectedIndex; bool sigma = k % 2 == 0, text = k > 1; Select(null);
            Show("DetText", text); Show("DetGrid", !text); detRows.Set(new string[0], new List<Row>()); Box("DetText").Text = "";
            if (folder == null) return;
            string dir = Path.Combine(folder, sigma ? Detect.SigmaFolder : Detect.YaraFolder), info = Path.Combine(dir, sigma ? Detect.SigmaInfo : Detect.YaraInfo), csv = Path.Combine(dir, sigma ? Detect.SigmaCsv : Detect.YaraCsv);
            try
            {
                string saved = Detect.Saved(info);
                if (detStop == null) Txt("DetStatus").Text = saved ?? (sigma ? "Sigma has not been run on this collection." : "YARA has not been run on this collection.");
                if (text) { if (saved != null) Box("DetText").Text = File.ReadAllText(info); return; }
                if (!File.Exists(csv)) return;
                CsvPage p = Csv.Load(csv, sigma ? "Sigma" : "YARA", "", RowCap, CancellationToken.None);
                string[] want = sigma ? SigmaView : YaraView; int[] at = want.Select(w => Array.IndexOf(p.Header, w)).ToArray();
                foreach (Row r in p.Rows) r.View = at.Select(i => i < 0 ? "" : r.Cells[i]).ToArray();
                FlagRows(p.Rows); detRows.Set(want.Select(w => w == "TimeUTC" ? "Time (UTC)" : w == "EventId" ? "Event ID" : w == "SHA256" ? "SHA-256" : w).ToArray(), p.Rows);
            }
            catch (Exception ex) { Txt("DetStatus").Text = Words.F("The results could not be read: {0}", ex.Message); }
        }

        public async void RunDetect(bool sigma)
        {
            if (folder == null || detStop != null) return;
            string dir = folder, table, rules = sigma ? sigmaRules : yaraRules, target = sigma ? sigmaLogs : yaraTarget ?? Path.Combine(folder, RawCopier.Folder); ArtifactFiles().TryGetValue("EventLogs", out table);
            var stop = detStop = new CancellationTokenSource(); Btn("DetStopBtn").IsEnabled = true; DescribeDetect();
            settingDet = true; Combo("DetPick").SelectedIndex = sigma ? 0 : 1; settingDet = false; Select(null); detRows.Set(new string[0], new List<Row>()); Show("DetText", false); Show("DetGrid", true);
            Txt("DetStatus").Foreground = Color("Dim"); Txt("DetStatus").Text = "Starting...";
            int last = 0; Action<string> progress = t => { int now = Environment.TickCount; if (last != 0 && now - last >= 0 && now - last < 100) return; last = now == 0 ? 1 : now; Window.Dispatcher.BeginInvoke(new Action(() => { if (detStop == stop && !stop.IsCancellationRequested) Txt("DetStatus").Text = t; })); };
            string result = null, error = null;
            try { result = await Task.Run(() => sigma ? Detect.Sigma(dir, rules, target, table, progress, stop.Token) : Detect.Yara(dir, rules, target, progress, stop.Token)); }
            catch (OperationCanceledException) { error = "Stopped. Results of an earlier run were kept."; }
            catch (Exception ex) { error = Words.F("This could not be finished: {0}.", ex.Message.TrimEnd('.')); }
            detStop = null;
            if (dir != folder) { DescribeDetect(); if (error != null) Warn(Path.GetFileName(dir) + ": " + error); return; }
            if (error == null)
            {
                FlushReason(); if (scanStop != null) scanStop.Cancel();
                scan = null; scanning = null; lead = null; UpdateLeadCount(); LoadFiles();
            }
            if (pageName == "Leads") ShowLeads(); if (pageName == "Report") ShowReport();
            DescribeDetect(); if (pageName == "Detection" && error == null) DrawDetect();
            Txt("DetStatus").Foreground = Color(error != null ? "Amber" : "Dim"); Txt("DetStatus").Text = error ?? result + " Matches are now on the Leads page.";
        }
    }
}
