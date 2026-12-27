using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace DaleelGui
{
    public class Ad1Disk : Disk
    {
        const int Head = 512;
        readonly List<FileStream> parts = new List<FileStream>(); long span;

        public Ad1Disk(string path)
        {
            Kind = "AD1 image";
            try
            {
                int count = 1;
                for (int n = 1; n <= count; n++)
                {
                    string p = path.Substring(0, path.Length - 1) + n.ToString(CultureInfo.InvariantCulture);
                    if (!File.Exists(p)) throw new FileNotFoundException("A part of the image is missing: " + Path.GetFileName(p) + ". All " + count + " parts must be in the same folder.");
                    var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.RandomAccess);
                    parts.Add(f); Files.Add(p);
                    var h = new byte[Head]; int got = 0, r; while (got < Head && (r = f.Read(h, got, Head - got)) > 0) got += r;
                    string sig = Encoding.ASCII.GetString(h, 0, 15);
                    if (sig.StartsWith("ADCRYPT", StringComparison.Ordinal)) throw new InvalidDataException("This AD1 image is encrypted. Open it in FTK Imager with its password or certificate, export the files, then use Exported files.");
                    if (got < Head || sig != "ADSEGMENTEDFILE") throw new InvalidDataException(Path.GetFileName(p) + " is not an AD1 image part.");
                    if (BitConverter.ToUInt32(h, 0x18) != n) throw new InvalidDataException(Path.GetFileName(p) + " is out of order. It says it is part " + BitConverter.ToUInt32(h, 0x18) + ".");
                    uint total = BitConverter.ToUInt32(h, 0x1C); long size = BitConverter.ToUInt32(h, 0x22) * 65536L;
                    if (n == 1) { if (total < 1 || total > 100000 || size <= Head) throw new InvalidDataException("The image header is damaged."); count = (int)total; span = size - Head; }
                    else if (total != count || size - Head != span) throw new InvalidDataException(Path.GetFileName(p) + " belongs to another image.");
                    if (n < count && f.Length < size) throw new InvalidDataException(Path.GetFileName(p) + " is incomplete.");
                    Length += Math.Min(f.Length - Head, span);
                }
            }
            catch { Dispose(); throw; }
        }

        public override int ReadSome(long at, byte[] b, int off, int count)
        {
            if (at < 0 || at >= Length) return 0;
            FileStream f = parts[(int)(at / span)]; long p = at % span;
            f.Position = p + Head;
            return f.Read(b, off, (int)Math.Min(count, span - p));
        }
        public override void Dispose() { foreach (FileStream f in parts) f.Dispose(); }
    }

    public class Ad1Volume : IVolume
    {
        class Item { public long Next, Child, Meta, Data, Size; public uint Type; public string Name; public Dictionary<long, string> Info = new Dictionary<long, string>(); }

        readonly Disk disk; readonly int chunk; readonly long first; long root;
        readonly Dictionary<long, long> parent = new Dictionary<long, long>();
        readonly Dictionary<long, List<NtfsFile>> lists = new Dictionary<long, List<NtfsFile>>();
        public string Where = "";
        public int Others, Matched, NoHash;

        public Ad1Volume(Disk d)
        {
            disk = d; byte[] h = d.Read(0, 64);
            if (Encoding.ASCII.GetString(h, 0, 14) != "ADLOGICALIMAGE") throw new InvalidDataException("The AD1 image has no file list.");
            int version = BitConverter.ToInt32(h, 0x10); if (version != 3 && version != 4) throw new InvalidDataException("AD1 version " + version + " is not supported.");
            chunk = BitConverter.ToInt32(h, 0x18); first = BitConverter.ToInt64(h, 0x24);
            if (chunk <= 0 || chunk > 1 << 26) throw new InvalidDataException("The image header is damaged.");
        }

        static long Key(int category, int key) { return ((long)category << 32) | (uint)key; }
        static Exception Damaged() { return new InvalidDataException("The file list of the image is damaged."); }

        Item Read(long at)
        {
            byte[] b = disk.Read(at, 48); int n = BitConverter.ToInt32(b, 0x2C);
            if (n < 0 || n > 65536) throw Damaged();
            var i = new Item { Next = BitConverter.ToInt64(b, 0), Child = BitConverter.ToInt64(b, 8), Meta = BitConverter.ToInt64(b, 16), Data = BitConverter.ToInt64(b, 24), Size = BitConverter.ToInt64(b, 32), Type = BitConverter.ToUInt32(b, 40), Name = Encoding.UTF8.GetString(disk.Read(at + 48, n)) };
            if (i.Size < 0) throw Damaged();
            int left = 1000;
            for (long m = i.Meta; m != 0; )
            {
                byte[] h = disk.Read(m, 20); int len = BitConverter.ToInt32(h, 16);
                if (left-- == 0 || len < 0) throw Damaged();
                if (len <= 4096) i.Info[Key(BitConverter.ToInt32(h, 8), BitConverter.ToInt32(h, 12))] = Encoding.UTF8.GetString(disk.Read(m + 20, len)).Trim('\0', ' ');
                m = BitConverter.ToInt64(h, 0);
            }
            return i;
        }

        static string Info(Item i, int category, int key) { string s; return i.Info.TryGetValue(Key(category, key), out s) ? s : ""; }

        static DateTime Time(Item i, int key)
        {
            string s = Info(i, 5, key); DateTime t;
            return s.Length >= 15 && DateTime.TryParseExact(s.Substring(0, 15), "yyyyMMdd'T'HHmmss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out t) ? t : default(DateTime);
        }

        static NtfsFile File(Item i, long at)
        {
            return new NtfsFile { Record = at, Name = i.Name, Directory = i.Type == 5, Size = i.Size, Modified = Time(i, 8), Created = Time(i, 9), Accessed = Time(i, 7) };
        }

        public List<NtfsFile> List(long dir)
        {
            List<NtfsFile> r; if (lists.TryGetValue(dir, out r)) return r;
            r = new List<NtfsFile>(); var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (long at = dir == 0 ? first : Read(dir).Child; at != 0; )
            {
                if (parent.ContainsKey(at)) throw Damaged();
                parent[at] = dir;
                Item i = Read(at); string kind = Info(i, 2, 2); long here = at; at = i.Next;
                if (kind == "2" || kind == "4" || kind == "6" || kind == "9") continue;
                NtfsFile f = File(i, here);
                f.Name = string.Concat(f.Name.Select(c => c < 32 || "\\/:*?\"<>|".IndexOf(c) >= 0 ? '_' : c)).TrimEnd('.', ' ');
                if (f.Name == "") f.Name = "_";
                string name = f.Name; for (int n = 2; !names.Add(f.Name); n++) f.Name = name + " (" + n + ")";
                r.Add(f);
            }
            return lists[dir] = r;
        }

        NtfsFile Child(long dir, string name, bool folder) { return List(dir).FirstOrDefault(f => f.Directory == folder && f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)); }

        NtfsFile Walk(long from, string path)
        {
            var at = new NtfsFile { Record = from, Name = "", Directory = true };
            foreach (string part in path.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (at == null) return null;
                at = at.Directory ? Child(at.Record, part, true) ?? Child(at.Record, part, false) : null;
            }
            return at;
        }
        public NtfsFile Find(string path) { return Walk(root, path); }
        public NtfsFile Mft() { return Find("$MFT"); }

        public bool FindWindows()
        {
            var level = new List<KeyValuePair<long, string>> { new KeyValuePair<long, string>(0, "") }; int seen = 0; bool found = false;
            for (int depth = 0; depth < 8 && level.Count > 0; depth++)
            {
                var next = new List<KeyValuePair<long, string>>();
                foreach (var d in level)
                {
                    if (Walk(d.Key, "Windows\\System32\\config\\SYSTEM") != null) { if (found) Others++; else { found = true; root = d.Key; Where = d.Value == "" ? "the top of the image" : d.Value; } continue; }
                    foreach (NtfsFile f in List(d.Key)) if (f.Directory && seen++ < 20000) next.Add(new KeyValuePair<long, string>(f.Record, (d.Value == "" ? "" : d.Value + "\\") + f.Name));
                }
                level = next;
            }
            return found;
        }

        public void Refresh(NtfsFile f) { }

        Item Data(long record, string stream)
        {
            if (stream == "") return Read(record);
            NtfsFile s = List(record).FirstOrDefault(f => f.Name.Equals(stream, StringComparison.OrdinalIgnoreCase) || f.Name.EndsWith("_" + stream, StringComparison.OrdinalIgnoreCase));
            if (s == null) throw new FileNotFoundException("The image does not hold the " + stream + " data.");
            return Read(s.Record);
        }

        public long StreamSize(long record, string stream, out long empty) { empty = 0; return Data(record, stream).Size; }

        public long Copy(long record, string stream, bool skipEmptyStart, Action<byte[], int> to, Func<bool> stop)
        {
            Item i = Data(record, stream); long left = i.Size, skipped = 0; bool lead = skipEmptyStart;
            string md5 = Info(i, 1, 0x5001).ToUpperInvariant(), sha1 = Info(i, 1, 0x5002).ToUpperInvariant();
            if (left > 0 && i.Data == 0) throw new InvalidDataException("The image lists this file but does not hold its content.");
            using (MD5 m = MD5.Create()) using (SHA1 s = SHA1.Create())
            {
                long count = left == 0 ? 0 : BitConverter.ToInt64(disk.Read(i.Data, 8), 0);
                if (count < 0 || count != (left + chunk - 1) / chunk) throw new InvalidDataException("The block list of this file is damaged.");
                var o = new byte[chunk];
                for (long c = 0; c < count; c++)
                {
                    if (stop()) return skipped;
                    byte[] a = disk.Read(i.Data + 8 + c * 8, 16); long from = BitConverter.ToInt64(a, 0), len = BitConverter.ToInt64(a, 8) - from;
                    if (len < 3 || len > chunk * 2L + 1024) throw new InvalidDataException("The block list of this file is damaged.");
                    int want = (int)Math.Min(chunk, left), n = 0, r;
                    using (var z = new DeflateStream(new MemoryStream(disk.Read(from + 2, (int)len - 2)), CompressionMode.Decompress))
                        while (n < want && (r = z.Read(o, n, want - n)) > 0) n += r;
                    if (n != want) throw new InvalidDataException("A data block of this file is damaged.");
                    left -= n; m.TransformBlock(o, 0, n, null, 0); s.TransformBlock(o, 0, n, null, 0);
                    if (lead) { int k = 0; while (k < n && o[k] == 0) k++; if (k == n && left > 0) { skipped += n; continue; } lead = false; }
                    to(o, n);
                }
                m.TransformFinalBlock(o, 0, 0); s.TransformFinalBlock(o, 0, 0);
                if (md5 == "" && sha1 == "") NoHash++;
                else if (md5 != "" && md5 != Hex(m.Hash) || sha1 != "" && sha1 != Hex(s.Hash)) throw new InvalidDataException("The content does not match the hash stored in the image.");
                else Matched++;
            }
            return skipped;
        }
        static string Hex(byte[] b) { return BitConverter.ToString(b).Replace("-", ""); }
    }
}
