using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace DaleelGui
{
    public abstract class Disk : IDisposable
    {
        public long Length;
        public string Kind = "", StoredMd5 = "", StoredSha1 = "";
        public readonly List<string> Files = new List<string>();
        public abstract int ReadSome(long at, byte[] b, int off, int count);
        public abstract void Dispose();

        public void Read(long at, byte[] b, int off, int count)
        {
            while (count > 0)
            {
                int n = ReadSome(at, b, off, count);
                if (n <= 0) throw new EndOfStreamException("The image ends too early (at byte " + at + ").");
                at += n; off += n; count -= n;
            }
        }
        public byte[] Read(long at, int count) { var b = new byte[count]; Read(at, b, 0, count); return b; }

        public static readonly string[] RawExt = { ".dd", ".raw", ".img", ".001" };
        public static bool Supported(string path) { string x = Preflight.Ext(path); return x == ".e01" || x == ".ad1" || RawExt.Contains(x); }

        public static Disk Open(string path)
        {
            byte[] sig = new byte[8];
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read)) f.Read(sig, 0, 8);
            string s = Encoding.ASCII.GetString(sig, 0, 3);
            if (s == "EVF" && sig[3] == 9) return new EwfDisk(path);
            if (Preflight.Ext(path) == ".ad1") return new Ad1Disk(path);
            if (Preflight.Ext(path) == ".e01") throw new InvalidDataException(s == "LVF" ? "This is a logical evidence file (L01), not a disk image." : s == "EVF" && sig[3] == (byte)'2' ? "Ex01 images are not supported." : "This file is not a valid E01 image.");
            return new RawDisk(path);
        }
    }

    public class RawDisk : Disk
    {
        readonly List<FileStream> parts = new List<FileStream>(); readonly List<long> start = new List<long>();

        public RawDisk(string path)
        {
            Kind = "Raw image";
            var list = new List<string> { path };
            if (path.EndsWith(".001", StringComparison.Ordinal)) for (int i = 2; i < 1000; i++) { string p = path.Substring(0, path.Length - 3) + i.ToString("D3"); if (!File.Exists(p)) break; list.Add(p); }
            try { foreach (string p in list) { var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.RandomAccess); start.Add(Length); parts.Add(f); Files.Add(p); Length += f.Length; } }
            catch { Dispose(); throw; }
        }

        public override int ReadSome(long at, byte[] b, int off, int count)
        {
            if (at < 0 || at >= Length) return 0;
            int i = parts.Count - 1; while (start[i] > at) i--;
            parts[i].Position = at - start[i];
            return parts[i].Read(b, off, (int)Math.Min(count, parts[i].Length - (at - start[i])));
        }
        public override void Dispose() { foreach (FileStream f in parts) f.Dispose(); }
    }

    public class VolumeDisk : Disk
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
        readonly FileStream s;

        public VolumeDisk(string letter)
        {
            SafeFileHandle h = CreateFile("\\\\.\\" + letter.Substring(0, 1) + ":", 0x80000000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
            if (h.IsInvalid) throw new IOException("Cannot open volume " + letter.Substring(0, 1) + ": (Windows error " + Marshal.GetLastWin32Error() + ").");
            s = new FileStream(h, FileAccess.Read, 1); Length = long.MaxValue / 2; Kind = "Live volume";
        }

        public override int ReadSome(long at, byte[] b, int off, int count)
        {
            long a = at - at % 4096; int pre = (int)(at - a), total = pre + Math.Min(count, 1 << 20); if (total % 4096 != 0) total += 4096 - total % 4096;
            var t = new byte[total]; s.Position = a;
            int got = 0, n; while (got < total && (n = s.Read(t, got, total - got)) > 0) got += n;
            n = Math.Min(count, got - pre); if (n <= 0) return 0;
            Buffer.BlockCopy(t, pre, b, off, n); return n;
        }
        public override void Dispose() { s.Dispose(); }
    }

    public class EwfDisk : Disk
    {
        readonly List<FileStream> parts = new List<FileStream>();
        readonly List<long> pos = new List<long>(); readonly List<int> size = new List<int>(); readonly List<byte> packed = new List<byte>();
        int chunk;
        const int CacheSize = 64;
        readonly Dictionary<long, byte[]> cache = new Dictionary<long, byte[]>(); readonly Queue<long> order = new Queue<long>();

        static string Segment(string first, int n)
        {
            string stem = first.Substring(0, first.Length - 3); char e = first[first.Length - 3];
            if (n < 100) return stem + e + n.ToString("D2");
            n -= 100; char b = char.IsUpper(e) ? 'A' : 'a';
            return stem + (char)(e + n / 676) + (char)(b + n / 26 % 26) + (char)(b + n % 26);
        }

        public EwfDisk(string path)
        {
            Kind = "E01 image";
            try
            {
                long sectors = 0; bool done = false; int bps = 512, expected = 0;
                for (int n = 1; !done; n++)
                {
                    string p = Segment(path, n);
                    if (!File.Exists(p)) throw new FileNotFoundException("A part of the image is missing: " + Path.GetFileName(p) + ". All parts must be in the same folder.");
                    var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, FileOptions.RandomAccess);
                    parts.Add(f); Files.Add(p);
                    byte[] h = Get(f, 0, 13);
                    if (Encoding.ASCII.GetString(h, 0, 3) != "EVF" || h[3] != 9) throw new InvalidDataException(Path.GetFileName(p) + " is not an E01 image part.");
                    if (BitConverter.ToUInt16(h, 9) != n) throw new InvalidDataException(Path.GetFileName(p) + " is out of order. It says it is part " + BitConverter.ToUInt16(h, 9) + ".");
                    long at = 13, dataEnd = 0; bool next = false;
                    var seen = new HashSet<long>(); int before = pos.Count;
                    while (!next && !done)
                    {
                        if (!seen.Add(at)) throw new InvalidDataException("The section list of " + Path.GetFileName(p) + " is damaged.");
                        byte[] s = Get(f, at, 76);
                        string type = Encoding.ASCII.GetString(s, 0, 16).TrimEnd('\0');
                        long to = BitConverter.ToInt64(s, 16), len = BitConverter.ToInt64(s, 24), body = at + 76;
                        if (type == "volume" || type == "disk")
                        {
                            byte[] v = Get(f, body, 94);
                            expected = BitConverter.ToInt32(v, 4); bps = BitConverter.ToInt32(v, 12); chunk = checked(BitConverter.ToInt32(v, 8) * bps); sectors = BitConverter.ToInt64(v, 16) & 0xFFFFFFFFFFFF;
                            if (chunk <= 0 || chunk > 1 << 26) throw new InvalidDataException("The image header is damaged.");
                        }
                        else if (type == "sectors") dataEnd = at + len;
                        else if (type == "table") Table(f, body, dataEnd == 0 ? at : dataEnd, parts.Count - 1);
                        else if (type == "hash") StoredMd5 = Known(Get(f, body, 16));
                        else if (type == "digest") { byte[] d = Get(f, body, 36); StoredMd5 = Known(d.Take(16)); StoredSha1 = Known(d.Skip(16).Take(20)); }
                        else if (type == "next") next = true;
                        else if (type == "done") done = true;
                        if (!next && !done) { if (to <= at) throw new InvalidDataException("The section list of " + Path.GetFileName(p) + " is damaged."); at = to; }
                    }
                }
                if (chunk == 0) throw new InvalidDataException("The image has no volume section.");
                Length = sectors * bps;
                if (pos.Count < (Length + chunk - 1) / chunk) throw new InvalidDataException("The image is incomplete: " + pos.Count + " of " + (Length + chunk - 1) / chunk + " data blocks were found.");
            }
            catch { Dispose(); throw; }
        }

        static string Known(IEnumerable<byte> b) { return b.All(x => x == 0) ? "" : Hex(b); }
        static string Hex(IEnumerable<byte> b) { return string.Concat(b.Select(x => x.ToString("X2"))); }

        static byte[] Get(FileStream f, long at, int n)
        {
            var b = new byte[n]; int got = 0, k; f.Position = at;
            while (got < n && (k = f.Read(b, got, n - got)) > 0) got += k;
            if (got < n) throw new EndOfStreamException(Path.GetFileName(f.Name) + " ends too early.");
            return b;
        }

        void Table(FileStream f, long at, long dataEnd, int p)
        {
            byte[] h = Get(f, at, 24);
            int n = BitConverter.ToInt32(h, 0); long basis = BitConverter.ToInt64(h, 8);
            if (n < 0 || n > 1 << 24) throw new InvalidDataException("A block table is damaged.");
            if (n == 0) return;
            byte[] t = Get(f, at + 24, n * 4);
            long last = 0; bool over = false;
            for (int i = 0; i < n; i++)
            {
                uint v = BitConverter.ToUInt32(t, i * 4);
                bool z = !over && (v & 0x80000000) != 0; long o = over ? v : v & 0x7FFFFFFF;
                if (!over && o < last && !z && last > 0x70000000) { over = true; o = v; }
                last = o;
                long abs = basis + o;
                if (i > 0) size[size.Count - 1] = checked((int)(abs - pos[pos.Count - 1]));
                pos.Add(abs); packed.Add((byte)(z ? 1 : 0)); size.Add(checked((int)Math.Min(int.MaxValue, dataEnd - abs)));
                partOf.Add(p);
            }
        }
        readonly List<int> partOf = new List<int>();

        byte[] Block(long i)
        {
            byte[] r;
            if (cache.TryGetValue(i, out r)) return r;
            int want = (int)Math.Min(chunk, Length - i * chunk), k = (int)i, n = size[k];
            if (n <= 0) throw new InvalidDataException("Data block " + i + " has a wrong size.");
            bool guess = n > chunk + chunk / 8 + 1024;
            if (guess) n = (int)Math.Min(packed[k] == 0 ? chunk + 4 : chunk + chunk / 8 + 1024, parts[partOf[k]].Length - pos[k]);
            byte[] raw = Get(parts[partOf[k]], pos[k], n);
            if (packed[k] == 1)
            {
                r = new byte[want]; int got = 0, x;
                try { using (var d = new DeflateStream(new MemoryStream(raw, 2, raw.Length - 2), CompressionMode.Decompress)) while (got < want && (x = d.Read(r, got, want - got)) > 0) got += x; }
                catch (InvalidDataException) { throw new InvalidDataException("Data block " + i + " of the image is damaged."); }
                if (got < want) throw new InvalidDataException("Data block " + i + " of the image is damaged.");
                if (!guess && want == chunk && raw.Length >= 6) { uint a = Adler(r, r.Length); int e = raw.Length - 4; if (a != (uint)(raw[e] << 24 | raw[e + 1] << 16 | raw[e + 2] << 8 | raw[e + 3])) Damaged(i); }
            }
            else
            {
                if (raw.Length < want) throw new InvalidDataException("Data block " + i + " of the image is damaged.");
                r = raw; int data = Math.Min(chunk, raw.Length - 4);
                if (!guess && raw.Length >= data + 4 && data >= want && Adler(raw, data) != BitConverter.ToUInt32(raw, data)) Damaged(i);
                if (r.Length != want) Array.Resize(ref r, want);
            }
            if (order.Count >= CacheSize) cache.Remove(order.Dequeue());
            cache[i] = r; order.Enqueue(i);
            return r;
        }

        static void Damaged(long i) { throw new InvalidDataException("Data block " + i + " of the image fails its checksum."); }

        static uint Adler(byte[] b, int n)
        {
            uint a = 1, c = 0; int i = 0;
            while (n > 0) { int k = Math.Min(n, 3800); n -= k; while (k-- > 0) { a += b[i++]; c += a; } a %= 65521; c %= 65521; }
            return c << 16 | a;
        }

        public override int ReadSome(long at, byte[] b, int off, int count)
        {
            if (at < 0 || at >= Length) return 0;
            byte[] c = Block(at / chunk); int o = (int)(at % chunk), n = Math.Min(count, c.Length - o);
            Buffer.BlockCopy(c, o, b, off, n); return n;
        }
        public override void Dispose() { foreach (FileStream f in parts) f.Dispose(); }
    }

    public static class Partitions
    {
        public static List<long> Find(Disk d)
        {
            var r = new List<long>();
            if (d.Length < 1024) return r;
            byte[] m = d.Read(0, 512);
            if (Encoding.ASCII.GetString(m, 3, 4) == "NTFS" || Encoding.ASCII.GetString(m, 3, 8) == "-FVE-FS-") { r.Add(0); return r; }
            foreach (int ss in new[] { 512, 4096 })
            {
                if (d.Length < ss * 2) continue;
                byte[] g = d.Read(ss, 92);
                if (Encoding.ASCII.GetString(g, 0, 8) != "EFI PART") continue;
                long at = BitConverter.ToInt64(g, 72) * ss; int n = Math.Min(1024, BitConverter.ToInt32(g, 80)), sz = BitConverter.ToInt32(g, 84);
                if (sz < 128 || sz > 4096 || n < 0) continue;
                for (int i = 0; i < n && at + (i + 1L) * sz <= d.Length; i++) { byte[] e = d.Read(at + (long)i * sz, 48); if (e.Take(16).Any(x => x != 0)) Add(r, BitConverter.ToInt64(e, 32) * ss, d); }
                return r;
            }
            if (m[510] != 0x55 || m[511] != 0xAA) return r;
            for (int i = 0; i < 4; i++)
            {
                int e = 446 + i * 16; long lba = BitConverter.ToUInt32(m, e + 8); byte type = m[e + 4];
                if (type == 0 || lba == 0) continue;
                if (type != 5 && type != 15) { Add(r, lba * 512, d); continue; }
                long ebr = lba; int guard = 0;
                while (guard++ < 128 && (ebr + 1) * 512 <= d.Length)
                {
                    byte[] x = d.Read(ebr * 512, 512); if (x[510] != 0x55 || x[511] != 0xAA) break;
                    long p = BitConverter.ToUInt32(x, 454), next = BitConverter.ToUInt32(x, 470);
                    if (x[450] != 0 && p != 0) Add(r, (ebr + p) * 512, d);
                    if (next == 0) break;
                    ebr = lba + next;
                }
            }
            return r;
        }
        static void Add(List<long> r, long at, Disk d) { if (at > 0 && at + 512 <= d.Length && !r.Contains(at)) r.Add(at); }
    }

    public class NtfsFile
    {
        public long Record;
        public string Name;
        public bool Directory, Reparse;
        public FileAttributes Attributes;
        public DateTime Created, Modified, Accessed;
        public long Size;
    }

    public interface IVolume
    {
        NtfsFile Find(string path);
        NtfsFile Mft();
        List<NtfsFile> List(long dir);
        void Refresh(NtfsFile f);
        long StreamSize(long record, string stream, out long empty);
        long Copy(long record, string stream, bool skipEmptyStart, Action<byte[], int> to, Func<bool> stop);
    }

    public class NtfsVolume : IVolume
    {
        public class NotSupported : IOException { public NotSupported(string m) : base(m) { } }

        class Attr { public int Type, Flags; public string Name; public bool Resident; public byte[] Data; public long FirstVcn, LastVcn, Size, Valid; public int Unit; public List<long[]> Runs; }

        readonly Disk disk; readonly long start; readonly int cluster, recordSize, indexSize;
        readonly Attr mft;

        public static bool IsNtfs(Disk d, long at) { return Encoding.ASCII.GetString(d.Read(at, 512), 3, 8) == "NTFS    "; }
        public static bool IsBitLocker(Disk d, long at) { return Encoding.ASCII.GetString(d.Read(at, 512), 3, 8) == "-FVE-FS-"; }

        public NtfsVolume(Disk d, long at)
        {
            disk = d; start = at;
            byte[] b = d.Read(at, 512);
            if (Encoding.ASCII.GetString(b, 3, 8) != "NTFS    ") throw new InvalidDataException("This is not an NTFS volume.");
            int bps = BitConverter.ToUInt16(b, 11), spc = b[13]; if (spc > 128) spc = 1 << (256 - spc);
            cluster = bps * spc;
            recordSize = Units((sbyte)b[64]); indexSize = Units((sbyte)b[68]);
            if (bps < 256 || cluster <= 0 || cluster > 1 << 21 || recordSize < 512 || recordSize > 65536 || indexSize < 512 || indexSize > 1 << 21) throw new InvalidDataException("The NTFS boot sector is damaged.");
            byte[] r = d.Read(at + BitConverter.ToInt64(b, 48) * cluster, recordSize);
            if (!Fix(r, 0, recordSize, "FILE")) throw new InvalidDataException("The first $MFT record is damaged.");
            List<Attr> all = Parse(r);
            mft = Join(all.Where(a => a.Type == 0x80 && a.Name == "").ToList());
            if (mft == null || mft.Resident) throw new InvalidDataException("$MFT could not be located.");
            if (all.Any(a => a.Type == 0x20)) mft = Data(0, "");
        }

        int Units(sbyte v) { return v > 0 ? v * cluster : 1 << -v; }

        static bool Fix(byte[] b, int off, int size, string magic)
        {
            if (Encoding.ASCII.GetString(b, off, 4) != magic) return false;
            int u = BitConverter.ToUInt16(b, off + 4), n = BitConverter.ToUInt16(b, off + 6);
            if (n < 2 || u + n * 2 > size || (n - 1) * 512 > size) return false;
            for (int i = 1; i < n; i++)
            {
                int e = off + i * 512 - 2;
                if (b[e] != b[off + u] || b[e + 1] != b[off + u + 1]) return false;
                b[e] = b[off + u + i * 2]; b[e + 1] = b[off + u + i * 2 + 1];
            }
            return true;
        }

        byte[] Record(long n)
        {
            var b = new byte[recordSize];
            if (n < 0 || (n + 1) * recordSize > mft.Size) throw new InvalidDataException("$MFT record " + n + " does not exist.");
            ReadAttr(mft, n * recordSize, b, 0, recordSize);
            if (!Fix(b, 0, recordSize, "FILE")) throw new InvalidDataException("$MFT record " + n + " is damaged.");
            return b;
        }

        static List<long[]> Runs(byte[] b, int p, int end)
        {
            var r = new List<long[]>(); long lcn = 0;
            while (p < end && b[p] != 0)
            {
                int h = b[p++], l = h & 15, o = h >> 4;
                if (l == 0 || l > 8 || o > 8 || p + l + o > end) throw new InvalidDataException("A run list is damaged.");
                long len = 0; for (int i = 0; i < l; i++) len |= (long)b[p + i] << 8 * i; p += l;
                if (len <= 0) throw new InvalidDataException("A run list is damaged.");
                if (o == 0) { r.Add(new[] { -1L, len }); continue; }
                long d = 0; for (int i = 0; i < o; i++) d |= (long)b[p + i] << 8 * i;
                if (o < 8 && (b[p + o - 1] & 128) != 0) d |= -1L << 8 * o;
                p += o; lcn += d; r.Add(new[] { lcn, len });
            }
            return r;
        }

        static List<Attr> Parse(byte[] b)
        {
            var r = new List<Attr>(); int p = BitConverter.ToUInt16(b, 20);
            while (p + 16 <= b.Length)
            {
                int type = BitConverter.ToInt32(b, p); if (type == -1) break;
                int len = BitConverter.ToInt32(b, p + 4); if (len < 16 || p + len > b.Length) break;
                int nl = b[p + 9], no = BitConverter.ToUInt16(b, p + 10);
                var a = new Attr { Type = type, Flags = BitConverter.ToUInt16(b, p + 12), Resident = b[p + 8] == 0, Name = nl == 0 ? "" : Encoding.Unicode.GetString(b, p + no, nl * 2) };
                if (a.Resident)
                {
                    int sz = BitConverter.ToInt32(b, p + 16), o = BitConverter.ToUInt16(b, p + 20);
                    if (sz < 0 || o + sz > len) throw new InvalidDataException("A file record is damaged.");
                    a.Data = new byte[sz]; Buffer.BlockCopy(b, p + o, a.Data, 0, sz); a.Size = a.Valid = sz;
                }
                else
                {
                    a.FirstVcn = BitConverter.ToInt64(b, p + 16); a.LastVcn = BitConverter.ToInt64(b, p + 24); a.Unit = BitConverter.ToUInt16(b, p + 34);
                    if (a.FirstVcn == 0) { a.Size = BitConverter.ToInt64(b, p + 48); a.Valid = BitConverter.ToInt64(b, p + 56); }
                    a.Runs = Runs(b, p + BitConverter.ToUInt16(b, p + 32), p + len);
                }
                r.Add(a); p += len;
            }
            return r;
        }

        static Attr Join(List<Attr> parts)
        {
            if (parts.Count == 0) return null;
            parts = parts.OrderBy(a => a.FirstVcn).ToList(); Attr f = parts[0];
            if (f.Resident) return f;
            if (f.FirstVcn != 0) throw new InvalidDataException("The start of a file is missing.");
            var j = new Attr { Type = f.Type, Flags = f.Flags, Name = f.Name, Size = f.Size, Valid = f.Valid, Unit = f.Unit, Runs = new List<long[]>() };
            long vcn = 0;
            foreach (Attr a in parts) { if (a.FirstVcn != vcn) { if (a.FirstVcn < vcn) continue; throw new InvalidDataException("A part of a file is missing."); } j.Runs.AddRange(a.Runs); vcn += a.Runs.Sum(x => x[1]); }
            return j;
        }

        List<Attr> All(long record)
        {
            List<Attr> own = Parse(Record(record)); Attr l = Join(own.Where(a => a.Type == 0x20).ToList());
            if (l == null) return own;
            if (l.Size < 0 || l.Size > 1 << 24) throw new InvalidDataException("A file record is damaged."); byte[] b = new byte[l.Size]; ReadAttr(l, 0, b, 0, b.Length);
            var other = new HashSet<long>();
            for (int p = 0; p + 26 <= b.Length; ) { int n = BitConverter.ToUInt16(b, p + 4); if (n < 26) break; long x = BitConverter.ToInt64(b, p + 16) & 0xFFFFFFFFFFFF; if (x != record) other.Add(x); p += n; }
            foreach (long x in other) own.AddRange(Parse(Record(x)));
            return own;
        }

        Attr Data(long record, string stream) { return Join(All(record).Where(a => a.Type == 0x80 && a.Name == stream).ToList()); }

        void ReadAttr(Attr a, long at, byte[] b, int off, int count)
        {
            if (a.Resident) { Buffer.BlockCopy(a.Data, (int)at, b, off, count); return; }
            long run = 0; int i = 0;
            while (count > 0)
            {
                while (i < a.Runs.Count && at >= run + a.Runs[i][1] * cluster) run += a.Runs[i++][1] * cluster;
                if (i == a.Runs.Count) throw new EndOfStreamException("A file is longer than its data.");
                int n = (int)Math.Min(count, run + a.Runs[i][1] * cluster - at);
                if (at >= a.Valid) Array.Clear(b, off, n);
                else
                {
                    if (at + n > a.Valid) n = (int)(a.Valid - at);
                    if (a.Runs[i][0] < 0) Array.Clear(b, off, n); else disk.Read(start + a.Runs[i][0] * cluster + (at - run), b, off, n);
                }
                at += n; off += n; count -= n;
            }
        }

        static DateTime Time(byte[] b, int o) { long t = BitConverter.ToInt64(b, o); return t <= 0 || t > 2650467743999999999L ? default(DateTime) : DateTime.FromFileTimeUtc(t); }

        void Entries(byte[] b, int p, int end, Action<byte[], int> each, Action<long> child)
        {
            while (p + 16 <= end)
            {
                int len = BitConverter.ToUInt16(b, p + 8), fl = BitConverter.ToUInt16(b, p + 12);
                if (len < 16 || p + len > end) throw new InvalidDataException("A folder index is damaged.");
                if ((fl & 1) != 0) child(BitConverter.ToInt64(b, p + len - 8));
                if ((fl & 2) != 0) return;
                each(b, p); p += len;
            }
        }

        readonly Dictionary<long, List<NtfsFile>> lists = new Dictionary<long, List<NtfsFile>>();
        public List<NtfsFile> List(long dir) { List<NtfsFile> r; if (!lists.TryGetValue(dir, out r)) lists[dir] = r = ReadList(dir); return r; }

        List<NtfsFile> ReadList(long dir)
        {
            List<Attr> all = All(dir); var r = new List<NtfsFile>();
            Attr root = all.FirstOrDefault(a => a.Type == 0x90 && a.Name == "$I30"), tree = Join(all.Where(a => a.Type == 0xA0 && a.Name == "$I30").ToList());
            if (root == null) throw new InvalidDataException("This is not a folder.");
            Action<byte[], int> each = (b, p) => {
                int f = p + 16; if (BitConverter.ToUInt16(b, p + 10) < 66 || b[f + 65] == 2) return;
                uint at = BitConverter.ToUInt32(b, f + 56);
                r.Add(new NtfsFile { Record = BitConverter.ToInt64(b, p) & 0xFFFFFFFFFFFF, Name = Encoding.Unicode.GetString(b, f + 66, b[f + 64] * 2), Directory = (at & 0x10000000) != 0, Reparse = (at & 0x400) != 0,
                    Attributes = (FileAttributes)(at & 0xFFFFFFF), Created = Time(b, f + 8), Modified = Time(b, f + 16), Accessed = Time(b, f + 32), Size = BitConverter.ToInt64(b, f + 48) });
            };
            var todo = new Stack<long>(); var seen = new HashSet<long>();
            byte[] d = root.Data;
            Entries(d, 16 + BitConverter.ToInt32(d, 16), Math.Min(d.Length, 16 + BitConverter.ToInt32(d, 20)), each, todo.Push);
            while (todo.Count > 0)
            {
                long v = todo.Pop(); if (!seen.Add(v)) continue;
                if (tree == null) throw new InvalidDataException("A folder index is damaged.");
                var b = new byte[indexSize];
                ReadAttr(tree, v * (cluster <= indexSize ? cluster : 512), b, 0, indexSize);
                if (!Fix(b, 0, indexSize, "INDX")) throw new InvalidDataException("A folder index is damaged.");
                Entries(b, 24 + BitConverter.ToInt32(b, 24), Math.Min(indexSize, 24 + BitConverter.ToInt32(b, 28)), each, todo.Push);
            }
            return r;
        }

        public NtfsFile Find(string path)
        {
            var at = new NtfsFile { Record = 5, Name = "", Directory = true };
            foreach (string part in path.Split(new[] { '\\' }, StringSplitOptions.RemoveEmptyEntries))
            {
                if (at == null || !at.Directory || at.Reparse) return null;
                at = List(at.Record).FirstOrDefault(f => f.Name.Equals(part, StringComparison.OrdinalIgnoreCase));
            }
            return at;
        }

        public NtfsFile Mft() { return new NtfsFile { Record = 0, Name = "$MFT" }; }

        public void Refresh(NtfsFile f)
        {
            List<Attr> all = All(f.Record); Attr si = all.FirstOrDefault(a => a.Type == 0x10);
            if (si != null) { f.Created = Time(si.Data, 0); f.Modified = Time(si.Data, 8); f.Accessed = Time(si.Data, 24); f.Attributes = (FileAttributes)(BitConverter.ToUInt32(si.Data, 32) & 0xFFFFFFF); }
            Attr d = Join(all.Where(a => a.Type == 0x80 && a.Name == "").ToList()); if (d != null) f.Size = d.Size;
        }

        public long StreamSize(long record, string stream, out long empty)
        {
            empty = 0; Attr a = Data(record, stream);
            if (a == null) throw new FileNotFoundException("The file has no data.");
            if (!a.Resident) foreach (long[] r in a.Runs) { if (r[0] >= 0) break; empty += r[1] * cluster; }
            empty = Math.Min(empty, a.Size); return a.Size;
        }

        public long Copy(long record, string stream, bool skipEmptyStart, Action<byte[], int> to, Func<bool> stop)
        {
            List<Attr> all = All(record);
            Attr a = Join(all.Where(x => x.Type == 0x80 && x.Name == stream).ToList());
            if (a == null) throw new FileNotFoundException("The file has no data.");
            if (all.Any(x => x.Type == 0xC0 && x.Resident && x.Data.Length >= 4 && BitConverter.ToUInt32(x.Data, 0) == 0x80000017)) throw new NotSupported("The file uses Windows (WOF) compression, which cannot be read directly.");
            if ((a.Flags & 0x4000) != 0) throw new NotSupported("The file is encrypted (EFS).");
            if (a.Resident) { to(a.Data, a.Data.Length); return 0; }
            if ((a.Flags & 0xFF) != 0 && a.Unit > 0) { Unpack(a, to, stop); return 0; }
            long at = 0, skipped = 0;
            if (skipEmptyStart) foreach (long[] r in a.Runs) { if (r[0] >= 0) break; at += r[1] * cluster; }
            at = Math.Min(at, a.Size); skipped = at;
            var b = new byte[1 << 20];
            while (at < a.Size && !stop()) { int n = (int)Math.Min(b.Length, a.Size - at); ReadAttr(a, at, b, 0, n); to(b, n); at += n; }
            return skipped;
        }

        void Unpack(Attr a, Action<byte[], int> to, Func<bool> stop)
        {
            if (a.Unit > 8) throw new InvalidDataException("A file record is damaged.");
            int per = 1 << a.Unit, unit = checked(per * cluster); long done = 0;
            var map = new List<long>();
            int i = 0; long used = 0;
            while (done < a.Size && !stop())
            {
                map.Clear();
                while (map.Count < per)
                {
                    if (i == a.Runs.Count) { map.Add(-1); continue; }
                    map.Add(a.Runs[i][0] < 0 ? -1 : a.Runs[i][0] + used);
                    if (++used == a.Runs[i][1]) { i++; used = 0; }
                }
                var o = new byte[unit]; int real = map.Count(x => x >= 0);
                if (done < a.Valid && real > 0)
                {
                    var s = new byte[real * cluster]; int k = 0;
                    foreach (long c in map.Where(x => x >= 0)) disk.Read(start + c * cluster, s, k++ * cluster, cluster);
                    if (real == per) o = s; else Lznt1(s, o);
                }
                if (done + unit > a.Valid) { int from = (int)Math.Max(0, a.Valid - done); Array.Clear(o, from, unit - from); }
                int n = (int)Math.Min(unit, a.Size - done); to(o, n); done += n;
            }
        }

        public static void Lznt1(byte[] s, byte[] o)
        {
            int p = 0, chunk = 0;
            while (p + 2 <= s.Length && chunk < o.Length)
            {
                int h = BitConverter.ToUInt16(s, p); if (h == 0) break;
                p += 2; int end = p + (h & 0xFFF) + 1, w = chunk, stop = Math.Min(o.Length, chunk + 4096);
                if (end > s.Length) throw new InvalidDataException("Compressed data is damaged.");
                if ((h & 0x8000) == 0) Buffer.BlockCopy(s, p, o, w, Math.Min(end - p, stop - w));
                else while (p < end && w < stop)
                {
                    int tag = s[p++];
                    for (int i = 0; i < 8 && p < end && w < stop; i++)
                    {
                        if ((tag >> i & 1) == 0) { o[w++] = s[p++]; continue; }
                        if (p + 2 > end) throw new InvalidDataException("Compressed data is damaged.");
                        int t = BitConverter.ToUInt16(s, p); p += 2;
                        int lb = 12; for (int d = w - chunk - 1; d >= 16; d >>= 1) lb--;
                        int len = (t & (1 << lb) - 1) + 3, back = (t >> lb) + 1;
                        if (back > w - chunk) throw new InvalidDataException("Compressed data is damaged.");
                        while (len-- > 0 && w < stop) { o[w] = o[w - back]; w++; }
                    }
                }
                p = end; chunk += 4096;
            }
        }
    }

    public class WindowsImage : IDisposable
    {
        public Disk Disk; public IVolume Volume; public long Offset; public int Others;
        public void Dispose() { if (Disk != null) Disk.Dispose(); }

        public static bool Expected(Exception ex) { return ex is IOException || ex is UnauthorizedAccessException || ex is InvalidDataException || ex is ArgumentException || ex is IndexOutOfRangeException || ex is OverflowException || ex is NotSupportedException; }

        public static WindowsImage Open(string path, Action<string> say, bool whole = false)
        {
            var w = new WindowsImage { Disk = Disk.Open(path) };
            try
            {
                if (w.Disk is Ad1Disk)
                {
                    var a = new Ad1Volume(w.Disk); w.Volume = a;
                    if (!whole && !a.FindWindows()) throw new InvalidDataException("This AD1 image does not hold Windows\\System32\\config\\SYSTEM, so it cannot be examined as a Windows drive. Choose Exported files instead and select the same .ad1 file.");
                    w.Others = a.Others; return w;
                }
                List<long> at = Partitions.Find(w.Disk); int locked = 0, ntfs = 0;
                foreach (long p in at)
                {
                    try
                    {
                        if (NtfsVolume.IsBitLocker(w.Disk, p)) { locked++; continue; }
                        if (!NtfsVolume.IsNtfs(w.Disk, p)) continue;
                        ntfs++;
                        var v = new NtfsVolume(w.Disk, p);
                        if (v.Find("Windows\\System32\\config\\SYSTEM") == null) continue;
                        if (w.Volume == null) { w.Volume = v; w.Offset = p; } else w.Others++;
                    }
                    catch (Exception ex) { if (!Expected(ex)) throw; say("[!] Image: the partition at byte " + p + " could not be read: " + ex.Message); }
                }
                if (w.Volume == null) throw new InvalidDataException(locked > 0
                    ? "The image has a BitLocker partition, which is encrypted. Mount it with Arsenal Image Mounter, unlock it in Windows, then enter its drive letter."
                    : "No Windows installation was found in this image. Partitions: " + at.Count + ", NTFS: " + ntfs + ". If it holds single files only, export them and use Exported files.");
                if (locked > 0) say("[!] Image: " + locked + " BitLocker partition(s) are encrypted and were not examined.");
                return w;
            }
            catch { w.Dispose(); throw; }
        }

        public List<string> Verify(Action<string> say, Func<bool> stop, out bool ok)
        {
            ok = true;
            var want = new List<KeyValuePair<string, string>>(); var hash = new List<HashAlgorithm>();
            if (Disk.StoredMd5 != "") { want.Add(new KeyValuePair<string, string>("MD5", Disk.StoredMd5)); hash.Add(MD5.Create()); }
            if (Disk.StoredSha1 != "") { want.Add(new KeyValuePair<string, string>("SHA-1", Disk.StoredSha1)); hash.Add(SHA1.Create()); }
            if (want.Count == 0) { want.Add(new KeyValuePair<string, string>("SHA-256", "")); hash.Add(SHA256.Create()); }
            var b = new byte[1 << 20]; long at = 0; int tenth = 1;
            while (at < Disk.Length)
            {
                if (stop()) return null;
                int n = (int)Math.Min(b.Length, Disk.Length - at); Disk.Read(at, b, 0, n); at += n;
                foreach (HashAlgorithm h in hash) h.TransformBlock(b, 0, n, null, 0);
                if (at < Disk.Length && at >= Disk.Length / 10 * tenth) say("[*] Checking the image hash: " + tenth++ * 10 + "%");
            }
            var r = new List<string>();
            for (int i = 0; i < hash.Count; i++)
            {
                hash[i].TransformFinalBlock(b, 0, 0); string x = BitConverter.ToString(hash[i].Hash).Replace("-", ""); hash[i].Dispose();
                bool same = want[i].Value == "" || want[i].Value == x; ok &= same;
                r.Add(want[i].Key + " " + x + (want[i].Value == "" ? " (the image has no stored hash to compare with)" : same ? " (matches the hash stored in the image)" : " (DOES NOT MATCH the stored hash " + want[i].Value + ")"));
            }
            return r;
        }
    }

    public class DriveMap : IDisposable
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern bool DefineDosDevice(uint flags, string device, string target);
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        static extern uint QueryDosDevice(string device, char[] target, uint size);
        public string Letter; string folder;

        static bool Taken(char c) { return QueryDosDevice(c + ":", new char[2048], 2048) != 0 || Marshal.GetLastWin32Error() != 2 || Directory.Exists(c + ":\\"); }

        public static DriveMap Create(string folder)
        {
            var used = new HashSet<char>(Directory.GetLogicalDrives().Select(d => char.ToUpperInvariant(d[0])));
            for (char c = 'Z'; c > 'D'; c--)
            {
                if (used.Contains(c) || Taken(c)) continue;
                if (!DefineDosDevice(0, c + ":", folder)) return null;
                var m = new DriveMap { Letter = c + ":", folder = folder };
                try { if (Directory.Exists(c + ":\\C")) return m; } catch (IOException) { }
                m.Dispose(); return null;
            }
            return null;
        }
        public void Dispose() { if (Letter != null && DefineDosDevice(2 | 4, Letter, folder)) Letter = null; }
    }
}
