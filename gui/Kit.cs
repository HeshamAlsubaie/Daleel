using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace DaleelGui
{
    public class Kit
    {
        public const string FileName = "daleel_kit.txt", FolderName = "Daleel_USB", FilesHead = "FILES (SHA-256)";
        public string Folder, Made = "", ListHash = "";
        public CollectOptions Options = new CollectOptions();
        public readonly List<KeyValuePair<string, string>> Files = new List<KeyValuePair<string, string>>();

        static readonly string[] Extra = { "Daleel.exe", "Daleel.cmd", "Daleel_User_Guide.html" };

        static bool Safe(string rel) { return rel != "" && !Path.IsPathRooted(rel) && rel.IndexOf(':') < 0 && !rel.Split('\\', '/').Any(p => p == ".." || p == "." || p == ""); }

        public static Kit Read(string folder)
        {
            string path = Path.Combine(folder, FileName); if (!File.Exists(path)) return null;
            string[] l = File.ReadAllLines(path); if (l.Length == 0 || l[0] != "Daleel USB kit") throw new InvalidDataException(FileName + " is not a kit list");
            var k = new Kit { Folder = folder, ListHash = Integrity.HashFile(path) }; bool files = false; int n;
            foreach (string x in l.Skip(1))
            {
                if (x == FilesHead) { files = true; continue; }
                if (files)
                {
                    Match m = Regex.Match(x, "^([0-9A-Fa-f]{64})  (.+)$"); if (!m.Success) { if (x.Trim() != "") throw new InvalidDataException(FileName + " has a damaged line"); continue; }
                    if (!Safe(m.Groups[2].Value)) throw new InvalidDataException(FileName + " names a file outside the kit");
                    k.Files.Add(new KeyValuePair<string, string>(m.Groups[2].Value, m.Groups[1].Value)); continue;
                }
                int c = x.IndexOf(':'); if (c < 0) continue; string key = x.Substring(0, c).Trim(), v = x.Substring(c + 1).Trim();
                if (key == "Made") k.Made = v;
                else if (key == "Modules") k.Options.Modules = v.Split(',').Select(y => y.Trim()).Where(y => y != "").ToList();
                else if (key == "Days" && int.TryParse(v, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out n)) k.Options.Days = n;
                else if (key == "MaxEvents" && int.TryParse(v, NumberStyles.None, CultureInfo.InvariantCulture, out n)) k.Options.MaxEvents = n;
                else if (key == "Hash") k.Options.Hash = v == "yes";
                else if (key == "RawCopies") k.Options.RawCopies = v == "yes";
            }
            if (k.Files.Count == 0) throw new InvalidDataException(FileName + " lists no files");
            return k;
        }

        public List<string> Verify(CancellationToken stop)
        {
            var bad = new List<string>(); var known = new HashSet<string>(Files.Select(f => f.Key), StringComparer.OrdinalIgnoreCase);
            foreach (var f in Files)
            {
                stop.ThrowIfCancellationRequested(); string p = Path.Combine(Folder, f.Key);
                try { if (!File.Exists(p)) bad.Add(f.Key + " is missing"); else if (!Integrity.HashFile(p).Equals(f.Value, StringComparison.OrdinalIgnoreCase)) bad.Add(f.Key + " was changed"); }
                catch (IOException ex) { bad.Add(f.Key + " could not be read: " + ex.Message); }
                catch (UnauthorizedAccessException ex) { bad.Add(f.Key + " could not be read: " + ex.Message); }
            }
            string b = Folder.TrimEnd('\\') + "\\"; var dirs = new List<string> { Folder }; string rules = Path.Combine(Folder, "Rules"); var skipped = new List<string>();
            foreach (string f in Directory.GetFiles(Folder).Concat(Directory.Exists(rules) ? Detect.Below(rules, "*.*", skipped, stop) : new List<string>()))
                if (Regex.IsMatch(f, @"\.(exe|dll|ps1|cmd|bat|com|config|manifest)$", RegexOptions.IgnoreCase) && !known.Contains(f.Substring(b.Length))) bad.Add(f.Substring(b.Length) + " does not belong to the kit");
            return bad;
        }

        class Item { public string Rel, From; public byte[] Data; public long Size; }

        public static Kit Make(string home, string program, byte[] core, string target, CollectOptions o, string versions, string sigma, string yara, Action<string> progress, CancellationToken stop)
        {
            string dir = Path.Combine(target, FolderName); var items = new List<Item>(); var problems = new List<string>();
            if (Preflight.IsInside(dir, home) && Preflight.IsInside(home, dir)) throw new InvalidDataException("This is the folder Daleel is running from. Choose another drive");
            if (File.Exists(dir)) throw new InvalidDataException("There is already a file named " + FolderName);
            Kit old = Directory.Exists(dir) ? Read(dir) : null;
            if (old == null && Directory.Exists(dir) && Directory.EnumerateFileSystemEntries(dir).Any()) throw new InvalidDataException("The folder " + dir + " already holds other files. Move or rename it first");
            items.Add(new Item { Rel = "DaleelGUI.exe", From = program }); items.Add(new Item { Rel = "Daleel.ps1", Data = core });
            foreach (string x in Extra) if (File.Exists(Path.Combine(home, x))) items.Add(new Item { Rel = x, From = Path.Combine(home, x) });
            Action<string, string> rules = (from, to) => { if (Directory.Exists(from)) foreach (string f in Detect.Below(from, "*.*", problems, stop)) items.Add(new Item { Rel = to + "\\" + f.Substring(from.TrimEnd('\\').Length + 1), From = f }); };
            rules(sigma, "Rules\\Sigma"); rules(yara, "Rules\\Yara");
            if (problems.Count > 0) throw new IOException("Some rules could not be read. " + problems[0]);
            foreach (Item i in items) i.Size = i.Data != null ? i.Data.Length : new FileInfo(i.From).Length;
            long need = items.Sum(i => i.Size) + (20L << 20), free = -1; try { free = new DriveInfo(Path.GetPathRoot(dir)).AvailableFreeSpace; } catch (ArgumentException) { }
            if (free >= 0 && free < need) throw new IOException("Not enough free space. The kit needs " + (need >> 20) + " MB");

            Directory.CreateDirectory(dir); string list = Path.Combine(dir, FileName);
            if (old != null) { File.Delete(list); foreach (var f in old.Files) { stop.ThrowIfCancellationRequested(); string p = Path.Combine(dir, f.Key); if (File.Exists(p)) File.Delete(p); } }
            var lines = new List<string> { "Daleel USB kit", "Made      : " + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + " UTC", "Versions  : " + versions, "Modules   : " + string.Join(",", o.Modules), "Days      : " + o.Days.ToString(CultureInfo.InvariantCulture), "MaxEvents : " + o.MaxEvents.ToString(CultureInfo.InvariantCulture), "Hash      : " + (o.Hash ? "yes" : "no"), "RawCopies : " + (o.RawCopies ? "yes" : "no"), "", FilesHead };
            int n = 0;
            foreach (Item i in items)
            {
                stop.ThrowIfCancellationRequested(); if (n++ % 25 == 0) progress("Copying " + n + " of " + items.Count + "...");
                string to = Path.Combine(dir, i.Rel); Directory.CreateDirectory(Path.GetDirectoryName(to)); string want = i.Data != null ? Integrity.Hex(i.Data) : Integrity.HashFile(i.From);
                if (i.Data != null) File.WriteAllBytes(to, i.Data); else { File.Copy(i.From, to, true); File.SetAttributes(to, FileAttributes.Normal); }
                lines.Add(want + "  " + i.Rel);
            }
            string tmp = list + ".tmp"; File.WriteAllLines(tmp, lines, new UTF8Encoding(true)); File.Move(tmp, list);
            progress("Checking the copies..."); Kit k = Read(dir); List<string> bad = k.Verify(stop);
            if (bad.Count > 0) { if (bad.Any(b => !b.EndsWith("does not belong to the kit", StringComparison.Ordinal))) File.Delete(list); throw new IOException("The kit did not pass its check: " + string.Join("; ", bad.Take(5))); }
            return k;
        }
    }
}
