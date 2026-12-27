using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Text;
using System.Threading;

namespace DaleelGui
{
    public class LogEvent
    {
        public string Channel = "", Provider = "", Computer = "", TimeUtc = "";
        public int Id; public long Record;
        public readonly Dictionary<string, string> Fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public readonly List<string> Order = new List<string>();
        public bool Whole = true;
        public string File = ""; public int Row;
        public void Set(string name, string value) { if (!Fields.ContainsKey(name)) Order.Add(name); else if (Fields[name] != value) value = Fields[name] + "\n" + value; Fields[name] = value; }
    }

    public class EvtxFile
    {
        class Node { public string Name; public Dictionary<string, string> Attrs; public StringBuilder Text; public List<Node> Kids; }
        class Slot { public int At, Size; public byte Type; }
        class Damaged : Exception { }

        byte[] c; int depth;
        public int Events, Skipped;

        public void Read(string path, CancellationToken stop, Action<LogEvent> found)
        {
            using (var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16))
            {
                var h = new byte[4096];
                if (Fill(f, h) < 128 || Encoding.ASCII.GetString(h, 0, 7) != "ElfFile") throw new InvalidDataException("Not an event log file (.evtx).");
                c = new byte[65536]; int n;
                while ((n = Fill(f, c)) >= 512)
                {
                    stop.ThrowIfCancellationRequested();
                    if (Encoding.ASCII.GetString(c, 0, 7) != "ElfChnk") { if (!Empty(c)) Skipped++; continue; }
                    int end = Math.Min(n, (int)Math.Min(65536u, BitConverter.ToUInt32(c, 48))), p = 512;
                    while (p + 28 <= end)
                    {
                        if (BitConverter.ToUInt32(c, p) != 0x00002A2A) { Skipped++; break; }
                        long size = BitConverter.ToUInt32(c, p + 4);
                        if (size < 28 || p + size > n) { Skipped++; break; }
                        LogEvent e = null;
                        try { e = Parse(p, (int)size); }
                        catch (Damaged) { } catch (IndexOutOfRangeException) { } catch (ArgumentException) { }
                        if (e == null) Skipped++; else { e.File = path; Events++; found(e); }
                        p += (int)size;
                    }
                }
            }
        }

        static int Fill(Stream s, byte[] b) { int n = 0, k; while (n < b.Length && (k = s.Read(b, n, b.Length - n)) > 0) n += k; return n; }
        static bool Empty(byte[] b) { for (int i = 0; i < 512; i++) if (b[i] != 0) return false; return true; }

        LogEvent Parse(int p, int size)
        {
            var e = new LogEvent { Record = BitConverter.ToInt64(c, p + 8), TimeUtc = Time(BitConverter.ToInt64(c, p + 16), "yyyy-MM-dd HH:mm:ss") };
            var root = new Node { Name = "" }; depth = 0;
            int q = p + 24; Fragment(ref q, p + size - 4, root, null);
            Node ev = Kid(root, "Event"), sys = ev == null ? null : Kid(ev, "System");
            if (sys == null) return null;
            foreach (Node k in sys.Kids ?? new List<Node>())
            {
                string t = Text(k);
                if (k.Name == "EventID") int.TryParse(t, NumberStyles.Integer, CultureInfo.InvariantCulture, out e.Id);
                else if (k.Name == "Channel") e.Channel = t;
                else if (k.Name == "Computer") e.Computer = t;
                else if (k.Name == "Level") e.Set("Level", t);
                else if (k.Name == "Provider") { string v; if (k.Attrs != null && k.Attrs.TryGetValue("Name", out v)) e.Provider = v; }
                else if (k.Name == "TimeCreated") { string v; if (k.Attrs != null && k.Attrs.TryGetValue("SystemTime", out v) && v.Length >= 19) e.TimeUtc = v.Substring(0, 19).Replace('T', ' '); }
                else if (k.Name == "Execution" && k.Attrs != null) foreach (var a in k.Attrs) e.Set("Execution_" + a.Key, a.Value);
                else if (k.Name == "Security" && k.Attrs != null) foreach (var a in k.Attrs) if (a.Key == "UserID") e.Set("Security_UserID", a.Value);
            }
            foreach (Node part in ev.Kids)
            {
                if (part.Name == "EventData") foreach (Node d in part.Kids ?? new List<Node>())
                {
                    string name; if (d.Attrs == null || !d.Attrs.TryGetValue("Name", out name) || name == "") name = d.Name == "Data" ? "Data" : d.Name;
                    e.Set(name, Text(d));
                }
                else if (part.Name == "UserData" || part.Name == "ProcessingErrorData") Leaves(part, e);
            }
            return e;
        }

        static void Leaves(Node n, LogEvent e)
        {
            if (n.Kids == null) return;
            foreach (Node k in n.Kids) if (k.Kids != null && k.Kids.Count > 0) Leaves(k, e); else e.Set(k.Name, Text(k));
        }
        static Node Kid(Node n, string name) { return n.Kids == null ? null : n.Kids.Find(k => k.Name == name); }
        static string Text(Node n) { return n.Text == null ? "" : n.Text.ToString(); }

        int U16(int p) { return BitConverter.ToUInt16(c, p); }
        int I32(int p) { return BitConverter.ToInt32(c, p); }

        string Name(ref int p)
        {
            int at = I32(p); p += 4;
            if (at < 0 || at + 8 > c.Length) throw new Damaged();
            int n = U16(at + 6); if (at + 8 + 2 * n > c.Length) throw new Damaged();
            if (at == p) p += 8 + 2 * n + 2;
            return Encoding.Unicode.GetString(c, at + 8, 2 * n);
        }

        void Fragment(ref int p, int end, Node into, List<Slot> slots)
        {
            if (++depth > 40) throw new Damaged();
            try
            {
                while (p < end)
                {
                    int t = c[p] & 0x3F;
                    if (t == 0) { p++; return; }
                    if (t == 0x0F) p += 4;
                    else if (t == 0x0C) Template(ref p, end, into);
                    else if (t == 0x01) Element(ref p, end, into, slots);
                    else if (t == 0x0A) { p++; Name(ref p); }
                    else if (t == 0x0B) p += 3 + 2 * U16(p + 1);
                    else throw new Damaged();
                }
            }
            finally { depth--; }
        }

        void Template(ref int p, int end, Node into)
        {
            int at = I32(p + 6); p += 10;
            if (at < 0 || at + 24 > c.Length) throw new Damaged();
            int size = I32(at + 20); if (size < 0 || at + 24 + size > c.Length) throw new Damaged();
            if (at == p) p += 24 + size;
            int n = I32(p); p += 4; if (n < 0 || p + 4L * n > end) throw new Damaged();
            var slots = new List<Slot>(n); int data = p + 4 * n;
            for (int i = 0; i < n; i++) { int z = U16(p); slots.Add(new Slot { At = data, Size = z, Type = c[p + 2] }); data += z; p += 4; }
            if (data > end) throw new Damaged();
            p = data; int body = at + 24; Fragment(ref body, at + 24 + size, into, slots);
        }

        void Element(ref int p, int end, Node into, List<Slot> slots)
        {
            if (++depth > 40) throw new Damaged();
            bool attrs = (c[p] & 0x40) != 0; p += 1 + 2;
            p += 4; var e = new Node { Name = Name(ref p) };
            if (attrs)
            {
                int stop = I32(p); p += 4; stop = stop < 0 || stop > end - p ? end : p + stop; e.Attrs = new Dictionary<string, string>();
                while (p < stop && (c[p] & 0x3F) == 0x06)
                {
                    p++; string n = Name(ref p); var v = new Node(); Content(ref p, end, v, slots, true); e.Attrs[n] = Text(v);
                }
            }
            if (into.Kids == null) into.Kids = new List<Node>(); into.Kids.Add(e);
            int t = c[p++] & 0x3F;
            if (t == 0x03) { depth--; return; }
            if (t != 0x02) throw new Damaged();
            Content(ref p, end, e, slots, false);
            if ((c[p++] & 0x3F) != 0x04) throw new Damaged();
            depth--;
        }

        void Content(ref int p, int end, Node e, List<Slot> slots, bool attribute)
        {
            while (p < end)
            {
                int t = c[p] & 0x3F;
                if (t == 0x05) { int n = U16(p + 2); if (p + 4 + 2 * n > c.Length) throw new Damaged(); Add(e, Encoding.Unicode.GetString(c, p + 4, 2 * n)); p += 4 + 2 * n; }
                else if (t == 0x0D || t == 0x0E)
                {
                    int i = U16(p + 1); p += 4;
                    if (slots == null || i >= slots.Count) throw new Damaged();
                    Slot s = slots[i];
                    if (s.Type == 0x21) { if (s.Size > 0) { int q = s.At; Fragment(ref q, s.At + s.Size, e, null); } }
                    else if (s.Type != 0) Add(e, Value(s.Type, s.At, s.Size));
                }
                else if (t == 0x08) { Add(e, ((char)U16(p + 1)).ToString()); p += 3; }
                else if (t == 0x07) { int n = U16(p + 1); if (p + 3 + 2 * n > c.Length) throw new Damaged(); Add(e, Encoding.Unicode.GetString(c, p + 3, 2 * n)); p += 3 + 2 * n; }
                else if (t == 0x09) { p++; string n = Name(ref p); Add(e, n == "lt" ? "<" : n == "gt" ? ">" : n == "amp" ? "&" : n == "quot" ? "\"" : n == "apos" ? "'" : ""); }
                else if (t == 0x01 && !attribute) Element(ref p, end, e, slots);
                else if (t == 0x0C && !attribute) Template(ref p, end, e);
                else return;
            }
        }
        static void Add(Node e, string s) { if (e.Text == null) e.Text = new StringBuilder(); e.Text.Append(s); }

        static string Time(long ft, string format) { try { return DateTime.FromFileTimeUtc(ft).ToString(format, CultureInfo.InvariantCulture); } catch (ArgumentOutOfRangeException) { return ""; } }

        string Value(byte type, int p, int size)
        {
            CultureInfo inv = CultureInfo.InvariantCulture;
            if ((type & 0x80) != 0)
            {
                int k = type & 0x7F;
                if (k == 1) return Encoding.Unicode.GetString(c, p, size & ~1).TrimEnd('\0').Replace('\0', '\n');
                int w = k == 3 || k == 4 ? 1 : k == 5 || k == 6 ? 2 : k == 7 || k == 8 || k == 11 || k == 13 || k == 20 ? 4 : k == 15 || k == 18 ? 16 : 8;
                var l = new List<string>(); for (int i = 0; i + w <= size && l.Count < 1000; i += w) l.Add(Value((byte)k, p + i, w));
                return string.Join("\n", l);
            }
            if (p + size > c.Length) throw new Damaged();
            switch (type)
            {
                case 1: return Encoding.Unicode.GetString(c, p, size & ~1).TrimEnd('\0');
                case 2: return Encoding.Default.GetString(c, p, size).TrimEnd('\0');
                case 3: return size < 1 ? "" : ((sbyte)c[p]).ToString(inv);
                case 4: return size < 1 ? "" : c[p].ToString(inv);
                case 5: return size < 2 ? "" : BitConverter.ToInt16(c, p).ToString(inv);
                case 6: return size < 2 ? "" : U16(p).ToString(inv);
                case 7: return size < 4 ? "" : I32(p).ToString(inv);
                case 8: return size < 4 ? "" : BitConverter.ToUInt32(c, p).ToString(inv);
                case 9: return size < 8 ? "" : BitConverter.ToInt64(c, p).ToString(inv);
                case 10: return size < 8 ? "" : BitConverter.ToUInt64(c, p).ToString(inv);
                case 11: return size < 4 ? "" : BitConverter.ToSingle(c, p).ToString(inv);
                case 12: return size < 8 ? "" : BitConverter.ToDouble(c, p).ToString(inv);
                case 13: return size < 4 ? "" : I32(p) != 0 ? "true" : "false";
                case 14: return BitConverter.ToString(c, p, size).Replace("-", "");
                case 15: { if (size < 16) return ""; var g = new byte[16]; Buffer.BlockCopy(c, p, g, 0, 16); return new Guid(g).ToString("B").ToUpperInvariant(); }
                case 16: return size == 4 ? "0x" + BitConverter.ToUInt32(c, p).ToString("x", inv) : size >= 8 ? "0x" + BitConverter.ToUInt64(c, p).ToString("x", inv) : "";
                case 17: return size < 8 ? "" : Time(BitConverter.ToInt64(c, p), "yyyy-MM-ddTHH:mm:ss.fffffffZ");
                case 18: return size < 16 ? "" : string.Format(inv, "{0:D4}-{1:D2}-{2:D2}T{3:D2}:{4:D2}:{5:D2}.{6:D3}Z", U16(p), U16(p + 2), U16(p + 6), U16(p + 8), U16(p + 10), U16(p + 12), U16(p + 14));
                case 19:
                {
                    if (size < 8) return ""; int n = c[p + 1]; if (8 + 4 * n > size) return "";
                    ulong a = 0; for (int i = 2; i < 8; i++) a = a << 8 | c[p + i];
                    var s = new StringBuilder("S-" + c[p].ToString(inv) + "-" + a.ToString(inv)); for (int i = 0; i < n; i++) s.Append('-').Append(BitConverter.ToUInt32(c, p + 8 + 4 * i).ToString(inv));
                    return s.ToString();
                }
                case 20: return size < 4 ? "" : "0x" + BitConverter.ToUInt32(c, p).ToString("x", inv);
                case 21: return size < 8 ? "" : "0x" + BitConverter.ToUInt64(c, p).ToString("x", inv);
                default: return "";
            }
        }
    }
}
