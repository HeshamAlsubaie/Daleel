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
        public static string Home = AppDomain.CurrentDomain.BaseDirectory;
        Kit kit; string kitState = "";
        CancellationTokenSource kitStop;

        void BuildKit()
        {
            Btn("KitBtn").Click += (s, e) => {
                if (kitStop != null) { kitStop.Cancel(); return; }
                string p = PickFolder("Choose the USB drive. A folder named " + Kit.FolderName + " is made there"); if (p != null) MakeKit(p);
            };
            try { kit = Kit.Read(Home); }
            catch (Exception ex) { Show("KitCard", true); Txt("KitText").Text = Words.F("The list of this USB kit cannot be used: {0}. Make the kit again on your own computer.", ex.Message); Txt("KitText").Foreground = Color("Red"); kitState = "the list could not be read"; return; }
            if (kit == null) return;
            Show("KitCard", true); Show("KitBtn", false);
            settingBook = true;
            foreach (var b in boxes) b.Value.IsChecked = kit.Options.Modules.Contains(b.Key);
            foreach (RadioButton r in Get<WrapPanel>("Books").Children) { var m = ((Playbook)r.Tag).Modules; r.IsChecked = false; if (modules.Where(x => x.Live && (m == null || m.Contains(x.Key))).Select(x => x.Key).ToList().All(kit.Options.Modules.Contains) && kit.Options.Modules.All(x => m == null || m.Contains(x))) { r.IsChecked = true; break; } }
            foreach (var b in boxes) b.Value.IsChecked = kit.Options.Modules.Contains(b.Key);
            settingBook = false;
            Pick("DaysBox", kit.Options.Days); Pick("MaxBox", kit.Options.MaxEvents);
            Get<CheckBox>("HashBox").IsChecked = kit.Options.Hash; Get<CheckBox>("RawBox").IsChecked = kit.Options.RawCopies;
            CheckKit();
        }

        void Pick(string box, int value) { foreach (ComboBoxItem i in Combo(box).Items) if ((int)i.Tag == value) Combo(box).SelectedItem = i; }

        async void CheckKit()
        {
            string made = "USB kit, made " + kit.Made + ". ", id = "made " + kit.Made + ", list SHA-256 " + kit.ListHash;
            kitState = id + ", check not finished when the run started"; Txt("KitText").Text = made + "Checking its files...";
            List<string> bad; try { bad = await Task.Run(() => kit.Verify(CancellationToken.None)); } catch (Exception ex) { bad = new List<string> { ex.Message }; }
            kitState = id + (bad.Count == 0 ? ", all " + kit.Files.Count + " files match" : ", PROBLEMS: " + string.Join("; ", bad.Take(20)));
            Txt("KitText").Text = made + (bad.Count == 0 ? "All " + Count(kit.Files.Count, "file matches", "files match") + " its list. Keep the drive connected until the run is finished." : "Do not use it before you know why:\n" + string.Join("\n", bad.Take(8)) + (bad.Count > 8 ? "\nand " + (bad.Count - 8) + " more" : ""));
            Txt("KitText").Foreground = Color(bad.Count == 0 ? "Green" : "Red");
        }

        public async void MakeKit(string target)
        {
            if (run != null || kitStop != null) return;
            CollectOptions o = ReadOptions(); o.Modules = modules.Where(m => m.Live && boxes[m.Key].IsChecked == true).Select(m => m.Key).ToList();
            Show("KitCard", true); Txt("KitText").Foreground = Color("Dim");
            if (o.Modules.Count == 0) { Txt("KitText").Foreground = Color("Amber"); Txt("KitText").Text = "Choose the playbook or modules for the kit first."; return; }
            var stop = kitStop = new CancellationTokenSource(); Btn("KitBtn").Content = "Stop making the kit"; string program = typeof(MainView).Assembly.Location, home = Home, sigma = sigmaRules, yara = yaraRules, versions = "GUI " + typeof(MainView).Assembly.GetName().Version.ToString(3) + ", core " + coreVersion;
            Action<string> progress = t => Window.Dispatcher.BeginInvoke(new Action(() => { if (kitStop == stop) Txt("KitText").Text = t; }));
            try
            {
                progress("Making the kit...");
                Kit k = await Task.Run(() => Kit.Make(home, program, core, target, o, versions, sigma, yara, progress, stop.Token));
                kitStop = null; Txt("KitText").Foreground = Color("Green");
                Txt("KitText").Text = "USB kit ready in " + k.Folder + ". " + Count(k.Files.Count, "file", "files") + " copied and checked. It starts with the choices below: " + Count(o.Modules.Count, "module", "modules") + (o.RawCopies ? ", with copies of the original files" : "") + "."
                    + (k.Files.Any(f => f.Key == "Daleel.exe") ? "" : " Daleel.exe was not beside this program, so the console version is not included.")
                    + "\nNote this value to check the kit later. SHA-256 of " + Kit.FileName + ": " + k.ListHash;
            }
            catch (OperationCanceledException) { Txt("KitText").Foreground = Color("Amber"); Txt("KitText").Text = "Stopped. The kit is not complete, so do not use it."; }
            catch (Exception ex) { Txt("KitText").Foreground = Color("Red"); Txt("KitText").Text = Words.F("The kit could not be made: {0}.", ex.Message.TrimEnd('.')); }
            finally { kitStop = null; Btn("KitBtn").Content = "Make USB kit..."; }
        }
    }
}
