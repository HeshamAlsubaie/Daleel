using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace DaleelGui
{
    public class RawCopier
    {
        public const string Folder = "Raw_Files", Manifest = "raw_files.csv";
        static readonly string[] Head = { "Module", "SourcePath", "SavedAs", "Status", "Size", "ModifiedUTC", "CreatedUTC", "AccessedUTC", "CopiedUTC", "Method", "SHA256", "Note" };
        const FileAttributes CloudOnly = (FileAttributes)0x400000 | (FileAttributes)0x40000 | FileAttributes.Offline;

        readonly string root, dest, letter;
        readonly HashSet<string> want;
        readonly Func<string, string, int> tool;
        readonly Action<string> say;
        readonly Func<bool> stop;
        readonly List<string[]> rows = new List<string[]>();
        readonly HashSet<string> done = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        readonly List<Item> plan = new List<Item>();
        int longNames;
        public int Copied, Failed;

        class Item { public string Module, Path, Stream = "", SaveAs; public FileInfo File; public NtfsFile Rec; public long Size; }

        readonly IVolume image;
        IVolume vol; VolumeDisk live;
        public bool HasSystem;

        public RawCopier(IVolume image, string dest, IEnumerable<string> modules, Action<string> say, Func<bool> stop) : this("Image", dest, modules ?? new string[0], null, say, stop) { this.image = vol = image; everything = modules == null; }
        readonly bool everything; int skipped;
        static readonly HashSet<string> NotArtifact = new HashSet<string>(".exe .dll .sys .mui .ocx .cpl .drv .scr .com .msi .msp .msu .cab .cat .ttf .ttc .fon .iso .wim .esd .vhd .vhdx .vmdk .mp3 .wav .mp4 .mkv .avi .mov .wmv .jpg .jpeg .png .gif .bmp .ico .pdf .docx .xlsx .pptx".Split(' '));

        public RawCopier(string root, string dest, IEnumerable<string> modules, Func<string, string, int> tool, Action<string> say, Func<bool> stop)
        {
            this.root = root.TrimEnd('\\') + "\\"; this.dest = dest.TrimEnd('\\'); this.tool = tool; this.say = say; this.stop = stop;
            want = new HashSet<string>(modules);
            letter = "C";
        }

        static string Utc(DateTime d) { return d.Year < 1602 ? "" : d.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture); }
        static string Mb(long n) { return (n / 1048576.0).ToString("#,0.0", CultureInfo.InvariantCulture) + " MB"; }
        bool Any(params string[] m) { return m.Any(want.Contains); }

        void Note(string module, string path, string status, string note) { rows.Add(new[] { module, path, "", status, "", "", "", "", "", "", "", note }); }

        void Files(string module, string dir, string pattern, int depth)
        {
            if (stop()) return;
            try
            {
                if (image != null)
                {
                    NtfsFile at = image.Find(dir.Substring(root.Length));
                    if (at != null && at.Directory) Walk(module, dir.TrimEnd('\\'), at.Record, new Regex("^" + Regex.Escape(pattern).Replace("\\*", ".*") + "$", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.Singleline), depth);
                    return;
                }
                var d = new DirectoryInfo(dir);
                if (!d.Exists) return;
                foreach (FileInfo f in d.GetFiles(pattern))
                    if (done.Add(f.FullName)) plan.Add(new Item { Module = module, Path = f.FullName, File = f });
                if (depth > 0) foreach (DirectoryInfo s in d.GetDirectories()) if ((s.Attributes & FileAttributes.ReparsePoint) == 0) Files(module, s.FullName, pattern, depth - 1);
            }
            catch (Exception ex)
            {
                if (!WindowsImage.Expected(ex)) throw;
                Failed++; Note(module, dir, "Not copied", "Folder could not be listed: " + ex.Message); say("[!] Raw copies: could not list " + dir + ": " + ex.Message);
            }
        }

        void Walk(string module, string dir, long record, Regex pattern, int depth)
        {
            if (stop()) return;
            foreach (NtfsFile f in image.List(record))
            {
                if (f.Directory && (depth == 0 || f.Reparse) || !f.Directory && !pattern.IsMatch(f.Name)) continue;
                if (f.Name.Trim('.', ' ') == "" || f.Name.IndexOfAny(new[] { '\\', '/', ':' }) >= 0 || f.Name.Any(char.IsControl)) { Failed++; Note(module, dir, "Not copied", "An entry has a name that Windows does not allow"); say("[!] Raw copies: skipped a name that Windows does not allow, in " + dir); continue; }
                string p = dir + "\\" + f.Name;
                if (everything && !f.Directory && NotArtifact.Contains(Preflight.Ext(f.Name))) { skipped++; Note(module, p, "Skipped", "This type of file is not an artifact"); continue; }
                if (!f.Directory) { if (done.Add(p)) plan.Add(new Item { Module = module, Path = p, Rec = f, Size = f.Size }); continue; }
                try { Walk(module, p, f.Record, pattern, depth - 1); }
                catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; Failed++; Note(module, p, "Not copied", "Folder could not be listed: " + ex.Message); say("[!] Raw copies: could not list " + p + ": " + ex.Message); }
            }
        }

        void FileSystem()
        {
            if (!Any("MFT", "UsnJrnl")) return;
            try
            {
                if (vol == null) { live = new VolumeDisk(root); vol = new NtfsVolume(live, 0); }
                if (Any("UsnJrnl"))
                {
                    NtfsFile j = vol.Find("$Extend\\$UsnJrnl");
                    if (j == null) { Note("UsnJrnl", root + "$Extend\\$UsnJrnl:$J", "Not copied", image is Ad1Volume ? "The image does not hold the change journal" : "This volume has no change journal"); say("[!] Raw copies: this volume has no change journal ($UsnJrnl)"); }
                    else { long empty, size = vol.StreamSize(j.Record, "$J", out empty); plan.Add(new Item { Module = "UsnJrnl", Path = root + "$Extend\\$UsnJrnl:$J", SaveAs = root + "$Extend\\$J", Stream = "$J", Rec = j, Size = size - empty }); }
                }
                long none; NtfsFile mft = vol.Mft();
                if (mft == null) { Note("MFT", root + "$MFT", "Not copied", "The image does not hold $MFT"); say("[!] Raw copies: the image does not hold $MFT"); }
                else plan.Add(new Item { Module = "MFT", Path = root + "$MFT", Rec = mft, Size = vol.StreamSize(mft.Record, "", out none) });
            }
            catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; Failed++; Note("MFT", root + "$MFT", "Not copied", ex.Message); say("[!] Raw copies: $MFT or $UsnJrnl could not be read: " + ex.Message); }
        }

        List<string> SubFolders(string dir)
        {
            try
            {
                if (image != null) { NtfsFile at = image.Find(dir.Substring(root.Length)); return at == null || !at.Directory ? new List<string>() : image.List(at.Record).Where(f => f.Directory && !f.Reparse && f.Name.Trim('.', ' ') != "" && f.Name.IndexOfAny(Path.GetInvalidFileNameChars()) < 0).Select(f => dir + "\\" + f.Name).ToList(); }
                var d = new DirectoryInfo(dir);
                return !d.Exists ? new List<string>() : d.GetDirectories().Where(s => (s.Attributes & FileAttributes.ReparsePoint) == 0).Select(s => s.FullName).ToList();
            }
            catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; Failed++; Note("", dir, "Not copied", "Folder could not be listed: " + ex.Message); say("[!] Raw copies: could not list " + dir + ": " + ex.Message); return new List<string>(); }
        }

        void TeamsDb(string dir, string saveAs)
        {
            foreach (string d in SubFolders(dir).Where(x => Regex.IsMatch(Path.GetFileName(x), "^https_teams\\..*\\.leveldb$", RegexOptions.IgnoreCase)))
            {
                int n = plan.Count; Files("Teams", d, "*", 0);
                if (saveAs != null) for (; n < plan.Count; n++) plan[n].SaveAs = saveAs + plan[n].Path.Substring(dir.Length);
            }
        }

        const long MailLimit = 1L << 30;
        void MailStores(string dir, string pattern)
        {
            int n = plan.Count; Files("Outlook", dir, pattern, 0);
            foreach (Item i in plan.Skip(n).ToList())
            {
                long size; try { size = i.File == null ? i.Size : i.File.Length; } catch (IOException) { continue; }
                if (size <= MailLimit) continue;
                plan.Remove(i); DateTime m = i.File != null ? i.File.LastWriteTimeUtc : i.Rec.Modified, c = i.File != null ? i.File.CreationTimeUtc : i.Rec.Created;
                rows.Add(new[] { "Outlook", i.Path, "", "Not copied", size.ToString(CultureInfo.InvariantCulture), Utc(m), Utc(c), "", "", "", "", "Mail store larger than 1 GB. Copy it separately if you need the mail." });
                say("[!] Raw copies: mail store larger than 1 GB was not copied: " + i.Path + " (" + Mb(size) + ")");
            }
        }

        const long ProgramLimit = 500L << 20;
        void PlanPrograms()
        {
            List<string> found = Programs.Find(dest + "\\" + letter, Any("Services"), Any("Autoruns"), Any("ScheduledTasks"), say);
            int missing = 0;
            foreach (string p in found)
            {
                if (stop()) return;
                NtfsFile f = null;
                try { f = image.Find(p); } catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; }
                if (f == null || f.Directory) { missing++; Note(ProgramModule, root + p, "Not found", "Named in the registry or a task, but not in the image"); continue; }
                if (f.Size > ProgramLimit) { Note(ProgramModule, root + p, "Not copied", "Larger than 500 MB"); continue; }
                if (done.Add(root + p)) plan.Add(new Item { Module = ProgramModule, Path = root + p, Rec = f, Size = f.Size });
            }
            if (missing > 0) say("[*] Program files: " + missing + " of " + found.Count + " named programs are not in the image. They are listed in " + Manifest + ".");
        }
        const string ProgramModule = "Program files";

        void Hive(string module, string path)
        {
            string dir = Path.GetDirectoryName(path), name = Path.GetFileName(path);
            foreach (string x in new[] { "", ".LOG", ".LOG1", ".LOG2" }) Files(module, dir, name + x, 0);
        }

        void Plan()
        {
            if (everything) { Files("Files", root, "*", 100); if (skipped > 0) say("[*] Raw copies: " + skipped + " program, media and document files were left in the image"); return; }
            FileSystem();
            string win = root + "Windows\\", cfg = win + "System32\\config\\", data = root + "ProgramData\\";
            Hive("Registry", cfg + "SYSTEM"); Hive("Registry", cfg + "SOFTWARE");
            if (Any("SAM", "Users")) Hive("SAM", cfg + "SAM");
            if (Any("EventLogs")) { Hive("AuditPolicy", cfg + "SECURITY"); Files("EventLogs", win + "System32\\winevt\\Logs", "*.evtx", 0); }
            if (Any("StartupInfo")) Files("StartupInfo", win + "System32\\wdi\\LogFiles\\StartupInfo", "*.xml", 0);
            if (Any("Prefetch")) Files("Prefetch", win + "Prefetch", "*.pf", 0);
            if (Any("Amcache")) { Hive("Amcache", win + "AppCompat\\Programs\\Amcache.hve"); Files("Amcache", win + "AppCompat\\Programs", "RecentFileCache.bcf", 0); }
            if (Any("PCA")) Files("PCA", win + "appcompat\\pca", "*.txt", 0);
            if (Any("SRUM")) Files("SRUM", win + "System32\\sru", "*", 0);
            if (Any("SetupAPI")) Files("SetupAPI", win + "INF", "setupapi.dev*.log", 0);
            if (Any("ScheduledTasks")) Files("ScheduledTasks", win + "System32\\Tasks", "*", 20);
            if (Any("DefenderLogs")) Files("DefenderLogs", data + "Microsoft\\Windows Defender\\Support", "MPLog-*.log", 0);
            if (Any("Autoruns")) { Files("Autoruns", data + "Microsoft\\Windows\\Start Menu\\Programs\\Startup", "*", 0); Files("Autoruns", win + "System32\\wbem\\Repository", "*", 0); }
            if (Any("RecycleBin")) Files("RecycleBin", root + "$Recycle.Bin", "$I*", 1);
            string[] remote = { "connection_trace.txt", "ad.trace", "ad_svc.trace", "Connections_incoming.txt", "Connections.txt", "TeamViewer*_Logfile*.log" };
            if (Any("RemoteAccess"))
            {
                foreach (string d in new[] { data + "AnyDesk", root + "Program Files\\TeamViewer", root + "Program Files (x86)\\TeamViewer", root + "Program Files (x86)\\AnyDesk", root + "Program Files\\AnyDesk" })
                    foreach (string p in remote) Files("RemoteAccess", d, p, 0);
                Files("RemoteAccess", win + "System32\\winevt\\Logs", "Application.evtx", 0);
            }
            var users = new List<string>();
            try
            {
                if (image == null) users = new DirectoryInfo(root + "Users").GetDirectories().Where(d => (d.Attributes & FileAttributes.ReparsePoint) == 0).Select(d => d.Name).ToList();
                else { NtfsFile u = image.Find("Users"); if (u != null) users = image.List(u.Record).Where(d => d.Directory && !d.Reparse).Select(d => d.Name).ToList(); }
            }
            catch (Exception ex) { if (!WindowsImage.Expected(ex)) throw; Failed++; Note("Users", root + "Users", "Not copied", ex.Message); say("[!] Raw copies: could not list user folders: " + ex.Message); }
            foreach (string user in users.Where(n => !new[] { "Public", "Default", "Default User", "All Users" }.Contains(n, StringComparer.OrdinalIgnoreCase)))
            {
                string u = root + "Users\\" + user + "\\", local = u + "AppData\\Local\\", roam = u + "AppData\\Roaming\\", recent = roam + "Microsoft\\Windows\\Recent";
                if (Any("UserAssist", "UserMRU", "RecentFiles", "Autoruns", "RDPClient", "MountPoints", "ShellBags", "InstalledSoftware", "Outlook")) Hive("User registry", u + "NTUSER.DAT");
                if (Any("ShellBags")) Hive("ShellBags", local + "Microsoft\\Windows\\UsrClass.dat");
                if (Any("LNKFiles")) { Files("LNKFiles", recent, "*.lnk", 0); Files("LNKFiles", roam + "Microsoft\\Office\\Recent", "*.lnk", 0); Files("LNKFiles", u + "Desktop", "*.lnk", 0); }
                if (Any("JumpLists")) { Files("JumpLists", recent + "\\AutomaticDestinations", "*", 0); Files("JumpLists", recent + "\\CustomDestinations", "*", 0); }
                if (Any("Autoruns")) Files("Autoruns", roam + "Microsoft\\Windows\\Start Menu\\Programs\\Startup", "*", 0);
                if (Any("PSHistory")) Files("PSHistory", roam + "Microsoft\\Windows\\PowerShell\\PSReadLine", "ConsoleHost_history.txt", 0);
                if (Any("RDPClient")) { Files("RDPClient", u + "Documents", "*.rdp", 0); Files("RDPClient", local + "Microsoft\\Terminal Server Client\\Cache", "*", 0); }
                if (Any("NotepadTabs")) Files("NotepadTabs", local + "Packages\\Microsoft.WindowsNotepad_8wekyb3d8bbwe\\LocalState\\TabState", "*.bin", 0);
                if (Any("WindowsTimeline")) foreach (string x in new[] { "ActivitiesCache.db", "ActivitiesCache.db-wal", "ActivitiesCache.db-shm" }) Files("WindowsTimeline", local + "ConnectedDevicesPlatform", x, 1);
                if (Any("Teams"))
                {
                    foreach (string b in new[] { roam + "Microsoft\\Teams" }.Concat(SubFolders(roam + "Microsoft\\Teams"))) TeamsDb(b + "\\IndexedDB", null);
                    foreach (string b in SubFolders(local + "Packages\\MSTeams_8wekyb3d8bbwe\\LocalCache\\Microsoft\\MSTeams\\EBWebView")) TeamsDb(b + "\\IndexedDB", u + "_Teams\\" + Path.GetFileName(b) + "\\IndexedDB");
                }
                if (Any("Outlook"))
                {
                    foreach (string d in new[] { local + "Microsoft\\Outlook", u + "Documents\\Outlook Files", u + "Documents", u + "Desktop", u + "Downloads" }) foreach (string x in new[] { "*.ost", "*.pst", "*.nst" }) MailStores(d, x);
                    foreach (string d in new[] { local + "Microsoft\\Windows\\INetCache\\Content.Outlook", local + "Microsoft\\Windows\\Temporary Internet Files\\Content.Outlook", local + "Microsoft\\Olk\\Attachments" }) Files("Outlook", d, "*", 4);
                }
                if (Any("Thumbcache")) Files("Thumbcache", local + "Microsoft\\Windows\\Explorer", "thumbcache_*.db", 0);
                if (Any("RemoteAccess")) foreach (string d in new[] { "AnyDesk", "TeamViewer" }) foreach (string p in remote) Files("RemoteAccess", roam + d, p, 0);
                if (Any("BrowserHistory"))
                {
                    foreach (string b in new[] { local + "Google\\Chrome\\User Data", local + "Microsoft\\Edge\\User Data", local + "BraveSoftware\\Brave-Browser\\User Data", roam + "Opera Software" })
                        foreach (string x in new[] { "History", "History-wal", "History-shm", "History-journal" }) Files("BrowserHistory", b, x, 2);
                    foreach (string x in new[] { "places.sqlite", "places.sqlite-wal", "places.sqlite-shm" }) Files("BrowserHistory", roam + "Mozilla\\Firefox\\Profiles", x, 1);
                }
            }
        }

        string Target(string source, out string note)
        {
            note = "";
            string t = dest + "\\" + letter + "\\" + source.Substring(root.Length);
            if (t.Length < 255 && Path.GetDirectoryName(t).Length < 245) return t;
            note = "Saved under a short name because the full path is too long";
            return dest + "\\Long_Paths\\" + (++longNames).ToString("D5", CultureInfo.InvariantCulture) + "_" + (Path.GetFileName(source).Length > 40 ? Path.GetFileName(source).Substring(Path.GetFileName(source).Length - 40) : Path.GetFileName(source));
        }

        void CopyOne(Item it)
        {
            string src = it.Path, note = "", method = it.Rec == null ? "Read" : image == null ? "Read from the volume" : "Read from the image", hash = null, target = null, now = "";
            long size = it.Size, empty = 0; DateTime m = default(DateTime), c = m, a = m;
            try
            {
                FileAttributes kind;
                if (it.Rec != null) { vol.Refresh(it.Rec); kind = it.Rec.Attributes; m = it.Rec.Modified; c = it.Rec.Created; a = it.Rec.Accessed; if (it.Stream == "") size = it.Rec.Size; }
                else { it.File.Refresh(); kind = it.File.Attributes; size = it.File.Length; m = it.File.LastWriteTimeUtc; c = it.File.CreationTimeUtc; a = it.File.LastAccessTimeUtc; }
                if ((kind & CloudOnly) != 0) { Failed++; rows.Add(new[] { it.Module, src, "", "Not copied", size.ToString(CultureInfo.InvariantCulture), Utc(m), Utc(c), Utc(a), "", "", "", image != null ? "Stored only in the cloud. Its content is not in the image." : "Stored only in the cloud. Reading it would download it to this computer." }); say("[!] Raw copies: skipped a cloud-only file: " + src); return; }
                target = Target(it.SaveAs ?? src, out note);
                if (it.SaveAs != null && it.Module == "Teams") note = (note + " Saved in a shorter folder because the original path is too long").Trim();
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                now = Utc(DateTime.UtcNow);
                Exception first = null;
                if (it.Rec != null) { hash = FromVolume(it, target, out empty); if (hash == null) { TryDelete(target); return; } }
                else
                {
                    try { hash = Stream(src, target); }
                    catch (IOException ex) { first = ex; }
                    catch (UnauthorizedAccessException ex) { first = ex; }
                    if (stop() && hash == null) { TryDelete(target); return; }
                }
                if (hash == null)
                {
                    TryDelete(target); method = "Shadow copy (esentutl /vss)";
                    int code = tool("esentutl.exe", "/y \"" + src + "\" /vss /d \"" + target + "\"");
                    if (stop()) { TryDelete(target); return; }
                    var f = new FileInfo(target);
                    if (!f.Exists || (code != 0 && f.Length != size) || (f.Length == 0 && size > 0)) { TryDelete(target); throw new IOException(first.Message.Trim() + " Shadow copy failed too (code " + code + ")."); }
                    if (code != 0) note = (note + " esentutl returned code " + code).Trim();
                    hash = Integrity.HashFile(target);
                }
                else if (Integrity.HashFile(target) != hash) { TryDelete(target); throw new IOException("The saved copy does not match what was read. The output drive may be faulty."); }
                long saved = new FileInfo(target).Length;
                if (it.File != null)
                {
                    it.File.Refresh();
                    if (it.File.Exists && (it.File.LastWriteTimeUtc != m || it.File.Length != size || saved != size)) note = (note + " The file was changing while it was copied").Trim();
                }
                else if (image == null) note = (note + " Read while Windows was running, so it can hold changes made during the copy").Trim();
                if (empty > 0) note = (note + " The first " + empty.ToString(CultureInfo.InvariantCulture) + " bytes are empty in the original and were left out").Trim();
                File.SetAttributes(target, FileAttributes.Normal);
                try { File.SetCreationTimeUtc(target, c); File.SetLastWriteTimeUtc(target, m); } catch (Exception ex) { if (!(ex is IOException || ex is UnauthorizedAccessException || ex is ArgumentException)) throw; note = (note + " Original times are only in this table").Trim(); }
                Copied++; if (src.EndsWith("\\config\\SYSTEM", StringComparison.OrdinalIgnoreCase)) HasSystem = true;
                rows.Add(new[] { it.Module, src, target.Substring(dest.Length + 1), "Copied", saved.ToString(CultureInfo.InvariantCulture), Utc(m), Utc(c), Utc(a), now, method, hash, note });
            }
            catch (Exception ex)
            {
                if (!WindowsImage.Expected(ex)) throw;
                if (it.Rec != null && target != null) TryDelete(target);
                Failed++;
                rows.Add(new[] { it.Module, src, "", "Not copied", size.ToString(CultureInfo.InvariantCulture), Utc(m), Utc(c), Utc(a), now, "", "", ex.Message });
                say("[!] Raw copies: not copied: " + src + ": " + ex.Message);
            }
        }

        string FromVolume(Item it, string target, out long empty)
        {
            long wrote = 0, none; long size = vol.StreamSize(it.Rec.Record, it.Stream, out none);
            using (var o = new FileStream(target, FileMode.CreateNew, FileAccess.Write))
            using (SHA256 h = SHA256.Create())
            {
                empty = vol.Copy(it.Rec.Record, it.Stream, it.Stream == "$J", (b, n) => { h.TransformBlock(b, 0, n, null, 0); o.Write(b, 0, n); wrote += n; }, stop);
                if (stop()) return null;
                if (image != null && wrote + empty != size) throw new InvalidDataException("Only " + wrote + " of " + (size - empty) + " bytes could be read.");
                h.TransformFinalBlock(new byte[0], 0, 0);
                return BitConverter.ToString(h.Hash).Replace("-", "");
            }
        }

        string Stream(string src, string target)
        {
            using (var i = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096, FileOptions.SequentialScan))
            using (var o = new FileStream(target, FileMode.CreateNew, FileAccess.Write))
            using (SHA256 h = SHA256.Create())
            {
                var b = new byte[1 << 20]; int n;
                while ((n = i.Read(b, 0, b.Length)) > 0) { if (stop()) return null; h.TransformBlock(b, 0, n, null, 0); o.Write(b, 0, n); }
                h.TransformFinalBlock(b, 0, 0);
                return BitConverter.ToString(h.Hash).Replace("-", "");
            }
        }

        static void TryDelete(string p) { try { if (File.Exists(p)) { File.SetAttributes(p, FileAttributes.Normal); File.Delete(p); } } catch (IOException) { } catch (UnauthorizedAccessException) { } }

        static long Free(string path) { try { return new DriveInfo(Path.GetPathRoot(path)).AvailableFreeSpace; } catch (ArgumentException) { return -1; } catch (IOException) { return -1; } catch (UnauthorizedAccessException) { return -1; } }

        public bool Run()
        {
            Directory.CreateDirectory(dest);
            bool ok = true;
            try
            {
                Plan();
                ok = CopyPlan();
                if (ok && !stop() && image != null && !everything && Any("Services", "Autoruns", "ScheduledTasks"))
                {
                    plan.Clear(); PlanPrograms();
                    if (plan.Count > 0 && !stop()) CopyPlan();
                }
            }
            finally { if (live != null) live.Dispose(); File.WriteAllLines(dest + "\\" + Manifest, new[] { Csv.Line(Head) }.Concat(rows.Select(r => Csv.Line(r))), new UTF8Encoding(true)); }
            return ok;
        }

        bool CopyPlan()
        {
                long total = 0; foreach (Item i in plan) { try { total += i.File == null ? i.Size : i.File.Length; } catch (IOException) { } }
                long free = Free(dest);
                say("[*] Raw copies: " + plan.Count + " files, " + Mb(total));
                if (stop()) { Note("", "", "Not copied", "Stopped by the examiner before copying started."); return true; }
                if (plan.Count == 0) { say("[!] Raw copies: no files were found"); Note("", "", "Not copied", "No files were found"); return true; }
                if (free >= 0 && free < total + (1L << 30))
                {
                    say("[-] Raw copies skipped: " + Mb(total) + " needed plus 1 GB to spare, but only " + Mb(free) + " is free.");
                    Note("", "", "Not copied", "Skipped: not enough free space"); return false;
                }
                foreach (var g in plan.GroupBy(i => i.Module).ToList())
                {
                    int before = Copied;
                    foreach (Item i in g) { if (stop()) break; CopyOne(i); }
                    say((Copied - before == g.Count() ? "[+]" : "[!]") + " Raw copies, " + g.Key + ": " + (Copied - before) + " of " + g.Count() + " files");
                    if (stop()) { Note("", "", "Not copied", "Stopped by the examiner. Later files were not copied."); break; }
                }
                return true;
        }
    }
}
