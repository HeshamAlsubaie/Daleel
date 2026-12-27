using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace DaleelGui
{
    public class YMap : List<KeyValuePair<string, object>>
    {
        public object Get(string k) { foreach (var p in this) if (p.Key == k) return p.Value; return null; }
        public string Str(string k) { object o = Get(k); return o as string ?? ""; }
    }

    public class Yaml
    {
        class Line { public int Indent; public string Text; public int No; }
        readonly List<string> raw; readonly List<Line> lines = new List<Line>(); int at, depth;
        public class Bad : Exception { public Bad(string m) : base(m) { } }

        public static List<object> Documents(string text)
        {
            var r = new List<object>(); var part = new List<string>();
            Action flush = () => { if (part.Any(l => l.Trim() != "" && !l.TrimStart().StartsWith("#", StringComparison.Ordinal))) r.Add(new Yaml(part).Parse()); part.Clear(); };
            foreach (string l in text.TrimStart('\uFEFF').Replace("\r\n", "\n").Split('\n')) if (l == "---" || l.StartsWith("--- ", StringComparison.Ordinal) || l == "...") flush(); else part.Add(l);
            flush(); return r;
        }

        Yaml(List<string> l) { raw = l.ToList(); }
        object Parse()
        {
            for (int i = 0; i < raw.Count; i++)
            {
                string t = raw[i].TrimStart(' '); if (t == "" || t.Trim() == "" || t[0] == '#') continue;
                if (t[0] == '\t') throw new Bad("line " + (i + 1) + " starts with a tab");
                lines.Add(new Line { Indent = raw[i].Length - t.Length, Text = t.TrimEnd(), No = i });
            }
            if (lines.Count == 0) return null;
            object o = Node(lines[0].Indent);
            if (at < lines.Count) throw new Bad("line " + (lines[at].No + 1) + " is not understood");
            return o;
        }

        static int KeyEnd(string t)
        {
            if (t[0] == '"' || t[0] == '\'') { int e = QuoteEnd(t, 0); return e > 0 && e + 1 < t.Length && t[e + 1] == ':' && (e + 2 == t.Length || t[e + 2] == ' ') ? e + 1 : -1; }
            if ("[{|>&*!%@`".IndexOf(t[0]) >= 0) return -1;
            for (int i = 0; i < t.Length; i++) { if (t[i] == ':' && (i + 1 == t.Length || t[i + 1] == ' ')) return i; if (t[i] == '#' && i > 0 && t[i - 1] == ' ') return -1; }
            return -1;
        }
        static int QuoteEnd(string t, int s)
        {
            char q = t[s];
            for (int i = s + 1; i < t.Length; i++)
            {
                if (q == '"' && t[i] == '\\') { i++; continue; }
                if (t[i] == q) { if (q == '\'' && i + 1 < t.Length && t[i + 1] == q) { i++; continue; } return i; }
            }
            return -1;
        }

        object Node(int indent)
        {
            if (++depth > 40) throw new Bad("too deeply nested");
            try
            {
                Line l = lines[at];
                if (l.Text == "-" || l.Text.StartsWith("- ", StringComparison.Ordinal)) return Seq(l.Indent);
                if (KeyEnd(l.Text) >= 0) return Map(l.Indent);
                at++; return Value(l.Text, l.Indent - 1, l);
            }
            finally { depth--; }
        }

        List<object> Seq(int indent)
        {
            var r = new List<object>();
            while (at < lines.Count && lines[at].Indent == indent && (lines[at].Text == "-" || lines[at].Text.StartsWith("- ", StringComparison.Ordinal)))
            {
                Line l = lines[at]; string rest = l.Text.Substring(1); string t = rest.TrimStart(' ');
                if (t == "" || t[0] == '#') { at++; r.Add(at < lines.Count && lines[at].Indent > indent ? Node(lines[at].Indent) : null); continue; }
                int k = indent + 1 + rest.Length - t.Length;
                if (t == "-" || t.StartsWith("- ", StringComparison.Ordinal) || KeyEnd(t) >= 0) { l.Indent = k; l.Text = t; r.Add(Node(k)); }
                else { at++; r.Add(Value(t, indent, l)); }
            }
            return r;
        }

        YMap Map(int indent)
        {
            var r = new YMap();
            while (at < lines.Count && lines[at].Indent == indent)
            {
                Line l = lines[at]; int c = KeyEnd(l.Text); if (c < 0) throw new Bad("line " + (l.No + 1) + " is not understood");
                object ko = Scalar(l.Text.Substring(0, c)); string key = ko as string ?? "null", v = l.Text.Substring(c + 1).Trim();
                if (r.Any(p => p.Key == key)) throw new Bad("\"" + key + "\" is there twice");
                at++; object o;
                if (v == "" || v[0] == '#')
                {
                    if (at < lines.Count && lines[at].Indent > indent) o = Node(lines[at].Indent);
                    else if (at < lines.Count && lines[at].Indent == indent && (lines[at].Text == "-" || lines[at].Text.StartsWith("- ", StringComparison.Ordinal))) o = Seq(indent);
                    else o = null;
                }
                else o = Value(v, indent, l);
                r.Add(new KeyValuePair<string, object>(key, o));
            }
            if (at < lines.Count && lines[at].Indent > indent) throw new Bad("line " + (lines[at].No + 1) + " has an unexpected indent");
            return r;
        }

        object Value(string v, int parent, Line l)
        {
            if (v[0] == '|' || v[0] == '>') return Block(v, parent, l);
            if (v[0] == '&' || v[0] == '*' || v[0] == '!') throw new Bad("line " + (l.No + 1) + " uses a YAML feature that is not supported");
            if (v[0] == '"' || v[0] == '\'')
            {
                int e; int blank = l.No;
                while ((e = QuoteEnd(v, 0)) < 0)
                {
                    if (at >= lines.Count) throw new Bad("line " + (l.No + 1) + " has a quote that is not closed");
                    int gap = lines[at].No - blank - 1; blank = lines[at].No;
                    bool join = v[0] == '"' && v.EndsWith("\\", StringComparison.Ordinal) && !v.EndsWith("\\\\", StringComparison.Ordinal);
                    v = (join ? v.Substring(0, v.Length - 1) : v + (gap > 0 ? new string('\u0001', gap) : " ")) + lines[at++].Text;
                }
                string rest = v.Substring(e + 1).Trim(); if (rest != "" && rest[0] != '#') throw new Bad("line " + (l.No + 1) + " has text after a quote");
                return ((string)Scalar(v.Substring(0, e + 1))).Replace('\u0001', '\n');
            }
            if (v[0] == '[' || v[0] == '{')
            {
                v = Uncomment(v); int p = 0; object o;
                while (!Balanced(v)) { if (at >= lines.Count) throw new Bad("line " + (l.No + 1) + " has a bracket that is not closed"); v += " " + Uncomment(lines[at++].Text); }
                o = Flow(v, ref p); if (v.Substring(p).Trim() != "") throw new Bad("line " + (l.No + 1) + " has text after a bracket");
                return o;
            }
            var b = new StringBuilder(Uncomment(v)); int last = l.No;
            while (at < lines.Count && lines[at].Indent > parent && b.Length == v.Length)
            {
                int gap = lines[at].No - last - 1; last = lines[at].No; string t = Uncomment(lines[at++].Text);
                b.Append(gap > 0 ? new string('\n', gap) : " ").Append(t); v = b.ToString();
            }
            return Scalar(b.ToString());
        }

        static string Uncomment(string v)
        {
            char q = '\0';
            for (int i = 0; i < v.Length; i++)
            {
                if (q != '\0') { if (q == '"' && v[i] == '\\') i++; else if (v[i] == q) q = '\0'; }
                else if ((v[i] == '"' || v[i] == '\'') && (i == 0 || "[{, ".IndexOf(v[i - 1]) >= 0) && (v[0] == '[' || v[0] == '{')) q = v[i];
                else if (v[i] == '#' && i > 0 && v[i - 1] == ' ') return v.Substring(0, i).TrimEnd();
            }
            return v;
        }
        static bool Balanced(string v)
        {
            int n = 0;
            for (int i = 0; i < v.Length; i++) { if ((v[i] == '"' || v[i] == '\'') && (i == 0 || "[{, ".IndexOf(v[i - 1]) >= 0)) { int e = QuoteEnd(v, i); if (e < 0) return false; i = e; } else if (v[i] == '[' || v[i] == '{') n++; else if (v[i] == ']' || v[i] == '}') n--; }
            return n <= 0;
        }
        object Flow(string v, ref int p)
        {
            if (++depth > 40) throw new Bad("too deeply nested");
            Func<int, int> skip = i => { while (i < v.Length && v[i] == ' ') i++; return i; };
            p = skip(p); if (p >= v.Length) throw new Bad("a bracket is not closed");
            object o;
            if (v[p] == '[')
            {
                var r = new List<object>(); p = skip(p + 1);
                while (p < v.Length && v[p] != ']') { r.Add(Flow(v, ref p)); p = skip(p); if (p < v.Length && v[p] == ',') p = skip(p + 1); else if (p >= v.Length || v[p] != ']') throw new Bad("a list is not understood"); }
                if (p >= v.Length) throw new Bad("a bracket is not closed"); p++; o = r;
            }
            else if (v[p] == '{')
            {
                var r = new YMap(); p = skip(p + 1);
                while (p < v.Length && v[p] != '}')
                {
                    object k = Flow(v, ref p), x = null; p = skip(p);
                    if (p < v.Length && v[p] == ':') { p++; x = Flow(v, ref p); p = skip(p); }
                    r.Add(new KeyValuePair<string, object>(k as string ?? "null", x));
                    if (p < v.Length && v[p] == ',') p = skip(p + 1); else if (p >= v.Length || v[p] != '}') throw new Bad("a map is not understood");
                }
                if (p >= v.Length) throw new Bad("a bracket is not closed"); p++; o = r;
            }
            else if (v[p] == '"' || v[p] == '\'') { int e = QuoteEnd(v, p); if (e < 0) throw new Bad("a quote is not closed"); o = Scalar(v.Substring(p, e - p + 1)); p = e + 1; }
            else { int s = p; while (p < v.Length && ",]}".IndexOf(v[p]) < 0 && !(v[p] == ':' && (p + 1 == v.Length || v[p + 1] == ' '))) p++; if (p == s) throw new Bad("a list is not understood"); o = Scalar(v.Substring(s, p - s)); }
            depth--; return o;
        }

        string Block(string v, int parent, Line l)
        {
            char style = v[0], chomp = v.Length > 1 && "+-".IndexOf(v[1]) >= 0 ? v[1] : ' ';
            if (Uncomment(v).Trim().Length > (chomp == ' ' ? 1 : 2)) throw new Bad("line " + (l.No + 1) + " uses a YAML feature that is not supported");
            var t = new List<string>(); int ind = -1, i = l.No + 1;
            for (; i < raw.Count; i++)
            {
                string s = raw[i]; int n = s.Length - s.TrimStart(' ').Length;
                if (s.Trim() == "") { t.Add(ind >= 0 && s.Length > ind ? s.Substring(ind) : ""); continue; }
                if (ind < 0) { if (n <= parent) break; ind = n; }
                if (n < ind) break;
                t.Add(s.Substring(ind));
            }
            while (at < lines.Count && lines[at].No < i) at++;
            int tail = 0; while (t.Count > 0 && t[t.Count - 1] == "") { t.RemoveAt(t.Count - 1); tail++; }
            if (t.Count == 0) return "";
            string x;
            if (style == '|') x = string.Join("\n", t);
            else
            {
                var b = new StringBuilder(t[0]); int blanks = 0;
                for (int k = 1; k < t.Count; k++)
                {
                    if (t[k] == "") { blanks++; continue; }
                    bool more = t[k][0] == ' ' || t[k - 1 - blanks].StartsWith(" ", StringComparison.Ordinal);
                    b.Append(more ? new string('\n', blanks + 1) : blanks > 0 ? new string('\n', blanks) : " ").Append(t[k]); blanks = 0;
                }
                x = b.ToString();
            }
            return chomp == '-' ? x : chomp == '+' ? x + new string('\n', tail + 1) : x + "\n";
        }

        static object Scalar(string v)
        {
            v = v.Trim(); if (v == "") return null;
            if (v[0] == '\'') return v.Substring(1, v.Length - 2).Replace("''", "'");
            if (v[0] != '"') return v == "~" || v == "null" || v == "Null" || v == "NULL" ? null : v;
            var b = new StringBuilder();
            for (int i = 1; i < v.Length - 1; i++)
            {
                if (v[i] != '\\') { b.Append(v[i]); continue; }
                char c = v[++i]; int n = c == 'x' ? 2 : c == 'u' ? 4 : c == 'U' ? 8 : 0, code;
                if (n > 0) { if (i + n >= v.Length || !int.TryParse(v.Substring(i + 1, n), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out code) || code > 0x10FFFF || code >= 0xD800 && code < 0xE000) throw new Bad("a \\" + c + " code is not valid"); b.Append(char.ConvertFromUtf32(code)); i += n; continue; }
                int at = "0abtnvfre \"/\\N_".IndexOf(c); if (at < 0) throw new Bad("\\" + c + " is not valid in a quoted text");
                b.Append("\0\a\b\t\n\v\f\r\u001b \"/\\\u0085\u00a0"[at]);
            }
            return b.ToString();
        }
    }

    public enum Tri { No, Maybe, Yes }

    public class EventView
    {
        public readonly LogEvent E;
        readonly Dictionary<string, string> lower = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        public static readonly HashSet<string> Kept = new HashSet<string>(("TargetUserName TargetDomainName SubjectUserName LogonType IpAddress WorkstationName ProcessName NewProcessName CommandLine ParentProcessName ServiceName ImagePath ServiceFileName TaskName ScriptBlockText Image "
            + "TargetObject DestinationIp DestinationPort QueryName Path Threat_Name Address User MemberName Status FailureReason Param1 Param3 ShareName ShareLocalPath RelativeTargetName IpPort connection resourceUri jobTitle url fileTime Operation Consumer PossibleCause ESS "
            + "CONSUMER NamespaceName RuleName ApplicationPath ModifyingApplication ClientProcessId").Split(' ').Select(x => x.Replace('_', ' ')), StringComparer.OrdinalIgnoreCase);
        static readonly Dictionary<string, string> As4688 = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { { "Image", "NewProcessName" }, { "ParentImage", "ParentProcessName" }, { "User", "SubjectUserName" }, { "LogonId", "SubjectLogonId" }, { "IntegrityLevel", "MandatoryLabel" }, { "ProcessId", "NewProcessId" }, { "ParentProcessId", "ProcessId" } };
        readonly bool is4688; protected bool Blank;
        public EventView(LogEvent e) { E = e; is4688 = e.Id == 4688 && e.Channel.Equals("Security", StringComparison.OrdinalIgnoreCase); }

        public string Get(string f, out bool unknown)
        {
            unknown = false; string v;
            if (Blank && f != "EventID" && f != "EventId" && f != "Channel") { unknown = true; return null; }
            switch (f) { case "EventID": case "EventId": return E.Id.ToString(CultureInfo.InvariantCulture); case "Channel": return E.Channel; case "Provider_Name": case "Provider": if (E.Fields.TryGetValue(f, out v)) return v; return E.Provider; case "Computer": case "ComputerName": return E.Computer; }
            if (is4688) { string m; if (As4688.TryGetValue(f, out m)) f = m; }
            if (E.Fields.TryGetValue(f, out v))
            {
                if (f == "MandatoryLabel") v = v == "S-1-16-16384" ? "System" : v == "S-1-16-12288" ? "High" : v == "S-1-16-8192" ? "Medium" : v == "S-1-16-4096" ? "Low" : v;
                return v;
            }
            unknown = !E.Whole && !Kept.Contains(f);
            return null;
        }
        public string Lower(string f, string value) { string l; if (!lower.TryGetValue(f, out l)) lower[f] = l = value.ToLowerInvariant(); return l; }
        public bool Cut(string v) { return !E.Whole && v.Length >= 203 && v.EndsWith("...", StringComparison.Ordinal); }
        public bool IsBlank { get { return Blank; } }
        string all; public string All { get { return all ?? (all = string.Join("\n", E.Fields.Values).ToLowerInvariant()); } }
    }

    public class SigmaRule
    {
        public class NotUsed : Exception { public bool Quiet; public NotUsed(string m) : base(m) { } }
        public string Id = "", Title = "", Level = "", Status = "", Description = "", Author = "", FalsePositives = "", References = "", File = "", Hash = "";
        public List<string> Attack = new List<string>();
        public string[] Channels; public HashSet<int> Ids;
        Func<EventView, Tri> test;
        public int Matches, Unsure; public bool Seen; public string Problem;
        public int LevelOrder { get { int i = Array.IndexOf(Levels, Level); return i < 0 ? 5 : i; } }
        public static readonly string[] Levels = { "critical", "high", "medium", "low", "informational" };

        public Tri Test(EventView e) { return test(e); }

        const string Sys = "Microsoft-Windows-Sysmon/Operational", Pwsh = "Microsoft-Windows-PowerShell/Operational,PowerShellCore/Operational";
        static readonly Dictionary<string, string> Cats = new Dictionary<string, string> {
            { "process_termination", Sys + "|5" }, { "driver_load", Sys + "|6" }, { "image_load", Sys + "|7" }, { "create_remote_thread", Sys + "|8" }, { "raw_access_thread", Sys + "|9" }, { "process_access", Sys + "|10" },
            { "file_event", Sys + "|11" }, { "file_change", Sys + "|2" }, { "file_delete", Sys + "|23,26" }, { "file_block_executable", Sys + "|27" }, { "file_block_shredding", Sys + "|28" }, { "file_executable_detected", Sys + "|29" },
            { "registry_event", Sys + "|12,13,14" }, { "registry_add", Sys + "|12" }, { "registry_delete", Sys + "|12" }, { "registry_set", Sys + "|13" }, { "registry_rename", Sys + "|14" }, { "network_connection", Sys + "|3" }, { "create_stream_hash", Sys + "|15" },
            { "pipe_created", Sys + "|17,18" }, { "wmi_event", Sys + "|19,20,21" }, { "dns_query", Sys + "|22" }, { "clipboard_capture", Sys + "|24" }, { "process_tampering", Sys + "|25" }, { "sysmon_status", Sys + "|4,16" }, { "sysmon_error", Sys + "|255" },
            { "process_creation", Sys + "|1" }, { "ps_module", Pwsh + "|4103" }, { "ps_script", Pwsh + "|4104" }, { "ps_classic_start", "Windows PowerShell|400" }, { "ps_classic_provider_start", "Windows PowerShell|600" } };
        static readonly Dictionary<string, string> Services = new Dictionary<string, string> {
            { "security", "Security" }, { "system", "System" }, { "application", "Application" }, { "sysmon", Sys }, { "powershell", Pwsh }, { "powershell-classic", "Windows PowerShell" }, { "windefend", "Microsoft-Windows-Windows Defender/Operational" },
            { "taskscheduler", "Microsoft-Windows-TaskScheduler/Operational" }, { "wmi", "Microsoft-Windows-WMI-Activity/Operational" }, { "bits-client", "Microsoft-Windows-Bits-Client/Operational" }, { "firewall-as", "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall" },
            { "terminalservices-localsessionmanager", "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" }, { "ntlm", "Microsoft-Windows-NTLM/Operational" }, { "applocker", "Microsoft-Windows-AppLocker/MSI and Script,Microsoft-Windows-AppLocker/EXE and DLL,Microsoft-Windows-AppLocker/Packaged app-Deployment,Microsoft-Windows-AppLocker/Packaged app-Execution" },
            { "codeintegrity-operational", "Microsoft-Windows-CodeIntegrity/Operational" }, { "appxdeployment-server", "Microsoft-Windows-AppXDeploymentServer/Operational" }, { "appxpackaging-om", "Microsoft-Windows-AppxPackaging/Operational" }, { "appmodel-runtime", "Microsoft-Windows-AppModel-Runtime/Admin" },
            { "dns-client", "Microsoft-Windows-DNS Client Events/Operational" }, { "dns-server", "DNS Server" }, { "dns-server-analytic", "Microsoft-Windows-DNS-Server/Analytical" }, { "msexchange-management", "MSExchange Management" }, { "driver-framework", "Microsoft-Windows-DriverFrameworks-UserMode/Operational" },
            { "smbclient-security", "Microsoft-Windows-SmbClient/Security" }, { "smbclient-connectivity", "Microsoft-Windows-SmbClient/Connectivity" }, { "smbserver-connectivity", "Microsoft-Windows-SMBServer/Connectivity" }, { "printservice-admin", "Microsoft-Windows-PrintService/Admin" }, { "printservice-operational", "Microsoft-Windows-PrintService/Operational" },
            { "security-mitigations", "Microsoft-Windows-Security-Mitigations/Kernel Mode,Microsoft-Windows-Security-Mitigations/User Mode" }, { "openssh", "OpenSSH/Operational" }, { "ldap", "Microsoft-Windows-LDAP-Client/Debug" }, { "shell-core", "Microsoft-Windows-Shell-Core/Operational" }, { "lsa-server", "Microsoft-Windows-LSA/Operational" },
            { "diagnosis-scripted", "Microsoft-Windows-Diagnosis-Scripted/Operational" }, { "capi2", "Microsoft-Windows-CAPI2/Operational" }, { "certificateservicesclient-lifecycle-system", "Microsoft-Windows-CertificateServicesClient-Lifecycle-System/Operational" }, { "iis-configuration", "Microsoft-IIS-Configuration/Operational" }, { "microsoft-servicebus-client", "Microsoft-ServiceBus-Client/Admin,Microsoft-ServiceBus-Client/Operational" } };

        static string Join(object o) { var l = o as List<object>; return l != null ? string.Join("; ", l.Select(x => x as string).Where(x => !string.IsNullOrEmpty(x))) : (o as string ?? "").Trim(); }

        public static SigmaRule Read(YMap y)
        {
            var r = new SigmaRule { Id = y.Str("id").Trim(), Title = y.Str("title").Trim(), Level = y.Str("level").Trim().ToLowerInvariant(), Status = y.Str("status").Trim().ToLowerInvariant(), Description = y.Str("description").Trim(), Author = Join(y.Get("author")), FalsePositives = Join(y.Get("falsepositives")), References = Join(y.Get("references")) };
            foreach (object t in y.Get("tags") as List<object> ?? new List<object>()) { Match m = Regex.Match(t as string ?? "", @"^attack\.(t\d{4}(?:\.\d{3})?)$", RegexOptions.IgnoreCase); if (m.Success) r.Attack.Add(m.Groups[1].Value.ToUpperInvariant()); }
            return r;
        }

        public void Compile(YMap y)
        {
            if (y.Get("correlation") != null || y.Str("type") == "correlation") throw new NotUsed("Rules that count or combine events are not supported");
            var src = y.Get("logsource") as YMap; var det = y.Get("detection") as YMap;
            if (src == null || det == null || Title == "") throw new NotUsed("Not a complete Sigma rule");
            if (Status == "deprecated" || Status == "unsupported") throw new NotUsed("Marked " + Status + " by its author");
            string prod = src.Str("product").ToLowerInvariant(), cat = src.Str("category").ToLowerInvariant(), svc = src.Str("service").ToLowerInvariant(), spec;
            if (prod != "windows") throw new NotUsed("Not a rule for Windows logs") { Quiet = true };
            if (cat != "" && !Cats.TryGetValue(cat, out spec)) throw new NotUsed("The log type \"" + cat + "\" is not in Windows event logs");
            if (cat == "" && !Services.TryGetValue(svc, out spec)) throw new NotUsed(svc == "" ? "The rule names no log" : "The log \"" + svc + "\" is not supported");
            spec = cat != "" ? Cats[cat] : Services[svc];
            string[] p = spec.Split('|'); Channels = p[0].Split(',');
            if (p.Length > 1) Ids = new HashSet<int>(p[1].Split(',').Select(x => int.Parse(x, CultureInfo.InvariantCulture)));
            if (cat == "process_creation" && svc == "security") { Channels = new[] { "Security" }; Ids = new HashSet<int> { 4688 }; }
            else if (cat == "process_creation" && svc == "") { Channels = new[] { Sys, "Security" }; Ids = new HashSet<int> { 1, 4688 }; }
            var parts = new Dictionary<string, Func<EventView, Tri>>(StringComparer.Ordinal);
            foreach (var k in det) if (k.Key != "condition") { if (k.Key == "timeframe") throw new NotUsed("Rules that count events over time are not supported"); parts[k.Key] = Search(k.Value); }
            object c = det.Get("condition"); var cl = c as List<object> ?? new List<object> { c };
            test = Or(cl.Select(x => new Condition(x as string ?? "", parts).Read()).ToList());
        }

        public bool Applies(string channel, int id)
        {
            if (!Channels.Contains(channel, StringComparer.OrdinalIgnoreCase) || Ids != null && !Ids.Contains(id)) return false;
            if (Ids != null && Ids.Contains(1) && Ids.Contains(4688)) return id == (channel.Equals("Security", StringComparison.OrdinalIgnoreCase) ? 4688 : 1);
            return true;
        }

        static Func<EventView, Tri> Or(List<Func<EventView, Tri>> l) { if (l.Count == 1) return l[0]; return e => { Tri r = Tri.No; foreach (var f in l) { Tri t = f(e); if (t == Tri.Yes) return t; if (t > r) r = t; } return r; }; }
        static Func<EventView, Tri> And(List<Func<EventView, Tri>> l) { if (l.Count == 1) return l[0]; return e => { Tri r = Tri.Yes; foreach (var f in l) { Tri t = f(e); if (t == Tri.No) return t; if (t < r) r = t; } return r; }; }

        class Condition
        {
            readonly List<string> t; int p, depth; readonly Dictionary<string, Func<EventView, Tri>> parts;
            public Condition(string s, Dictionary<string, Func<EventView, Tri>> d)
            {
                parts = d; if (s.Contains("|")) throw new NotUsed("Rules that count events are not supported");
                t = Regex.Matches(s, @"[()]|[^\s()]+").Cast<Match>().Select(m => m.Value).ToList(); if (t.Count == 0) throw new NotUsed("The rule has no condition");
            }
            public Func<EventView, Tri> Read() { var r = Any(); if (p < t.Count) throw new NotUsed("The condition is not understood near \"" + t[p] + "\""); return r; }
            bool Is(string w) { if (p < t.Count && t[p].Equals(w, StringComparison.OrdinalIgnoreCase)) { p++; return true; } return false; }
            Func<EventView, Tri> Any() { var l = new List<Func<EventView, Tri>> { All() }; while (Is("or")) l.Add(All()); return Or(l); }
            Func<EventView, Tri> All() { var l = new List<Func<EventView, Tri>> { One() }; while (Is("and")) l.Add(One()); return And(l); }
            Func<EventView, Tri> One()
            {
                if (++depth > 100) throw new NotUsed("The condition is too deeply nested");
                try
                {
                    if (Is("not")) { var f = One(); return e => (Tri)(2 - (int)f(e)); }
                    if (Is("(")) { var f = Any(); if (!Is(")")) throw new NotUsed("The condition has a bracket that is not closed"); return f; }
                    if (p >= t.Count) throw new NotUsed("The condition ends too early");
                    string w = t[p++]; int n;
                    if (p + 1 < t.Count && t[p].Equals("of", StringComparison.OrdinalIgnoreCase) && (w.Equals("all", StringComparison.OrdinalIgnoreCase) || w.Equals("any", StringComparison.OrdinalIgnoreCase) || int.TryParse(w, out n)))
                    {
                        p++; string who = t[p++];
                        var rx = new Regex("^" + Regex.Escape(who).Replace("\\*", ".*") + "$");
                        var l = parts.Where(k => who == "them" ? !k.Key.StartsWith("_", StringComparison.Ordinal) : rx.IsMatch(k.Key)).Select(k => k.Value).ToList();
                        if (l.Count == 0) throw new NotUsed("The condition names \"" + who + "\", which is not in the rule");
                        if (w.Equals("all", StringComparison.OrdinalIgnoreCase)) return And(l);
                        if (w.Equals("any", StringComparison.OrdinalIgnoreCase) || w == "1") return Or(l);
                        int need = int.Parse(w, CultureInfo.InvariantCulture);
                        return e => { int y = 0, m = 0; foreach (var f in l) { Tri x = f(e); if (x == Tri.Yes) y++; else if (x == Tri.Maybe) m++; } return y >= need ? Tri.Yes : y + m >= need ? Tri.Maybe : Tri.No; };
                    }
                    Func<EventView, Tri> r; if (!parts.TryGetValue(w, out r)) throw new NotUsed("The condition names \"" + w + "\", which is not in the rule");
                    return r;
                }
                finally { depth--; }
            }
        }

        static Func<EventView, Tri> Search(object o)
        {
            var m = o as YMap; var l = o as List<object>;
            if (m != null) { if (m.Count == 0) throw new NotUsed("The rule has an empty selection"); return And(m.Select(k => Field(k.Key, k.Value)).ToList()); }
            if (l != null && l.Count > 0) return Or(l.Select(x => x is YMap ? Search(x) : Keyword(x as string)).ToList());
            if (o is string) return Keyword((string)o);
            throw new NotUsed("The rule has an empty selection");
        }

        static Func<EventView, Tri> Keyword(string k)
        {
            if (string.IsNullOrEmpty(k)) throw new NotUsed("The rule has an empty keyword");
            Pattern p = Pattern.Make(k, true, true, false);
            return e => !e.IsBlank && p.Hit(e.All, e.All) ? Tri.Yes : e.E.Whole ? Tri.No : Tri.Maybe;
        }

        static Func<EventView, Tri> Field(string key, object value)
        {
            string[] k = key.Split('|'); string f = k[0]; var mods = k.Skip(1).Select(x => x.ToLowerInvariant()).ToList();
            var vals = value as List<object> ?? new List<object> { value }; if (vals.Count == 0) throw new NotUsed("The rule has an empty list");
            if (vals.Any(v => v is YMap || v is List<object>)) throw new NotUsed("The rule has a value that is not understood");
            bool all = mods.Remove("all"), dash = mods.Remove("windash"), cased = mods.Remove("cased");
            foreach (string x in mods) if (!Known.Contains(x)) throw new NotUsed("The modifier \"" + x + "\" is not supported");
            if (mods.Contains("expand")) throw new NotUsed("The rule needs values from your own network (placeholders)");
            if (f == "" && !mods.Contains("re")) { if (mods.Any(x => x != "contains")) throw new NotUsed("The rule has a keyword that is not understood"); var kw = vals.Select(v => Keyword(v as string)).ToList(); return all ? And(kw) : Or(kw); }
            if (f == "") throw new NotUsed("The rule has a keyword that is not understood");
            var tests = new List<Func<string, string, bool?>>();
            foreach (object vo in vals)
            {
                string v = vo as string;
                if (mods.Contains("exists")) { bool want = v == "true"; tests.Add((s, lo) => (s != null) == want); continue; }
                if (v == null) { tests.Add((s, lo) => string.IsNullOrEmpty(s)); continue; }
                if (mods.Contains("fieldref")) { string other = v; bool st = mods.Contains("startswith"), en = mods.Contains("endswith"), co = mods.Contains("contains"); return Ref(f, vals.Select(x => x as string).ToList(), st, en, co, all); }
                if (mods.Contains("re"))
                {
                    RegexOptions o = RegexOptions.CultureInvariant; if (mods.Contains("i")) o |= RegexOptions.IgnoreCase; if (mods.Contains("m")) o |= RegexOptions.Multiline; if (mods.Contains("s")) o |= RegexOptions.Singleline;
                    Regex rx; try { rx = new Regex(v, o, TimeSpan.FromSeconds(1)); } catch (ArgumentException) { throw new NotUsed("The rule has a search pattern that is not understood"); }
                    tests.Add((s, lo) => s != null && rx.IsMatch(s)); continue;
                }
                if (mods.Contains("cidr")) { var net = Cidr(v); tests.Add((s, lo) => s != null && net(s)); continue; }
                if (mods.Any(x => x == "gt" || x == "gte" || x == "lt" || x == "lte"))
                {
                    double n; if (!double.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out n)) throw new NotUsed("The rule compares with something that is not a number");
                    string op = mods.First(x => x[0] == 'g' || x[0] == 'l');
                    tests.Add((s, lo) => { double x; return s != null && Num(s, out x) && (op == "gt" ? x > n : op == "gte" ? x >= n : op == "lt" ? x < n : x <= n); }); continue;
                }
                var forms = new List<Pattern>(); bool before = mods.Contains("contains") || mods.Contains("endswith"), after = mods.Contains("contains") || mods.Contains("startswith");
                if (mods.Contains("base64") || mods.Contains("base64offset") || mods.Contains("wide") || mods.Contains("utf16le") || mods.Contains("utf16") || mods.Contains("utf16be"))
                {
                    string plain = Pattern.Plain(v); if (plain == null) throw new NotUsed("The rule encodes a value with wildcards");
                    if (!mods.Contains("base64") && !mods.Contains("base64offset") || mods.Contains("utf16") || mods.Contains("utf16be")) throw new NotUsed("This text encoding is not supported");
                    byte[] raw = (mods.Contains("wide") || mods.Contains("utf16le") ? Encoding.Unicode : Encoding.UTF8).GetBytes(plain);
                    if (mods.Contains("base64")) forms.Add(Pattern.Literal(Convert.ToBase64String(raw), before, after, true));
                    else for (int i = 0; i < 3; i++)
                    {
                        string s = Convert.ToBase64String(new byte[i].Select(z => (byte)32).Concat(raw).ToArray()); int cut = (raw.Length + i) % 3;
                        s = s.Substring(new[] { 0, 2, 3 }[i], s.Length - new[] { 0, 2, 3 }[i] - new[] { 0, 3, 2 }[cut]); forms.Add(Pattern.Literal(s, true, true, true));
                    }
                }
                else foreach (string d in dash ? Dashes(v) : new List<string> { v }) forms.Add(Pattern.Make(d, before, after, cased));
                tests.Add((s, lo) => { if (s == null) return false; foreach (Pattern q in forms) if (q.Hit(s, lo)) return true; return false; });
            }
            return e =>
            {
                bool unknown; string s = e.Get(f, out unknown); if (unknown) return Tri.Maybe;
                string lo = s == null ? null : e.Lower(f, s); Tri r = all ? Tri.Yes : Tri.No;
                foreach (var t in tests)
                {
                    Tri x = t(s, lo) == true ? Tri.Yes : Tri.No;
                    if (x == Tri.No && s != null && s.IndexOf('\n') >= 0) foreach (string part in s.Split('\n')) if (t(part, part.ToLowerInvariant()) == true) { x = Tri.Yes; break; }
                    if (x == Tri.No && s != null && e.Cut(s)) x = Tri.Maybe;
                    if (x == Tri.No && s == null && !e.E.Whole && (t("-", "-") == true || t("", "") == true)) x = Tri.Maybe;
                    if (all) { if (x < r) r = x; if (r == Tri.No) return r; } else { if (x > r) r = x; if (r == Tri.Yes) return r; }
                }
                return r;
            };
        }
        static readonly HashSet<string> Known = new HashSet<string>("contains startswith endswith re i m s cidr gt gte lt lte exists fieldref base64 base64offset wide utf16le utf16 utf16be expand".Split(' '));

        static Func<EventView, Tri> Ref(string f, List<string> others, bool st, bool en, bool co, bool all)
        {
            var l = others.Select(o => (Func<EventView, Tri>)(e =>
            {
                bool u1, u2; string a = e.Get(f, out u1), b = e.Get(o ?? "", out u2); if (u1 || u2) return Tri.Maybe; if (a == null || b == null) return Tri.No;
                StringComparison c = StringComparison.OrdinalIgnoreCase;
                return (st ? a.StartsWith(b, c) : en ? a.EndsWith(b, c) : co ? a.IndexOf(b, c) >= 0 : a.Equals(b, c)) ? Tri.Yes : e.Cut(a) || e.Cut(b) ? Tri.Maybe : Tri.No;
            })).ToList();
            return all ? And(l) : Or(l);
        }

        static bool Num(string s, out double x)
        {
            long h; x = 0; s = s.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) { if (!long.TryParse(s.Substring(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out h)) return false; x = h; return true; }
            return double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out x);
        }

        static Func<string, bool> Cidr(string v)
        {
            int cut = v.IndexOf('/'), bits; IPAddress a; if (cut < 0 || !IPAddress.TryParse(v.Substring(0, cut), out a) || !int.TryParse(v.Substring(cut + 1), out bits)) throw new NotUsed("The rule has a network range that is not understood");
            byte[] n = a.GetAddressBytes(); if (bits < 0 || bits > n.Length * 8) throw new NotUsed("The rule has a network range that is not understood");
            return s => { IPAddress x; if (!IPAddress.TryParse(s, out x)) return false; byte[] b = x.GetAddressBytes(); if (b.Length != n.Length) return false; for (int i = 0; i < bits; i++) if (((b[i / 8] ^ n[i / 8]) & (0x80 >> (i % 8))) != 0) return false; return true; };
        }

        static List<string> Dashes(string v)
        {
            var at = Regex.Matches(v, @"\B[-/]\b").Cast<Match>().Select(m => m.Index).ToList(); var r = new List<string> { v };
            if (at.Count > 4) throw new NotUsed("The rule has too many dash variants");
            foreach (int i in at) r = r.SelectMany(s => "-/\u2013\u2014\u2015".Select(c => s.Substring(0, i) + c + s.Substring(i + 1))).ToList();
            return r.Distinct().ToList();
        }

        class Pattern
        {
            string lit; bool before, after, cased; Regex rx;
            static List<KeyValuePair<char, bool>> Split(string v)
            {
                var r = new List<KeyValuePair<char, bool>>();
                for (int i = 0; i < v.Length; i++)
                    if (v[i] == '\\' && i + 1 < v.Length && "*?\\".IndexOf(v[i + 1]) >= 0) r.Add(new KeyValuePair<char, bool>(v[++i], false));
                    else r.Add(new KeyValuePair<char, bool>(v[i], v[i] == '*' || v[i] == '?'));
                return r;
            }
            public static string Plain(string v) { var s = Split(v); return s.Any(x => x.Value) ? null : new string(s.Select(x => x.Key).ToArray()); }
            public static Pattern Literal(string s, bool before, bool after, bool cased) { return new Pattern { lit = cased ? s : s.ToLowerInvariant(), before = before, after = after, cased = cased }; }
            public static Pattern Make(string v, bool before, bool after, bool cased)
            {
                var s = Split(v);
                while (s.Count > 0 && s[0].Value && s[0].Key == '*') { before = true; s.RemoveAt(0); }
                while (s.Count > 0 && s[s.Count - 1].Value && s[s.Count - 1].Key == '*') { after = true; s.RemoveAt(s.Count - 1); }
                if (!s.Any(x => x.Value)) return Literal(new string(s.Select(x => x.Key).ToArray()), before, after, cased);
                var b = new StringBuilder(before ? "" : "\\A"); foreach (var x in s) b.Append(x.Value ? x.Key == '*' ? ".*?" : "." : Regex.Escape(x.Key.ToString())); if (!after) b.Append("\\z");
                return new Pattern { cased = cased, rx = new Regex(cased ? b.ToString() : b.ToString().ToLowerInvariant().Replace("\\a", "\\A"), RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)) };
            }
            public bool Hit(string s, string lower)
            {
                if (!cased) s = lower;
                if (rx != null) return rx.IsMatch(s);
                return before && after ? s.IndexOf(lit, StringComparison.Ordinal) >= 0 : before ? s.EndsWith(lit, StringComparison.Ordinal) : after ? s.StartsWith(lit, StringComparison.Ordinal) : s == lit;
            }
        }
    }

    public class SigmaSet
    {
        public readonly List<SigmaRule> Rules = new List<SigmaRule>(), NotUsed = new List<SigmaRule>();
        public int OtherSystems, Files; public string Folder = "", Hash = "";
        static readonly string[] Skip = { "deprecated", "unsupported", "tests", "rules-placeholder", "regression_data", ".git", ".github" };

        public static SigmaSet Load(string folder, System.Threading.CancellationToken stop)
        {
            var s = new SigmaSet { Folder = folder }; var files = new List<string>(); var all = new StringBuilder(); var ids = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Action<string> walk = null;
            walk = d => { files.AddRange(Directory.GetFiles(d, "*.yml")); files.AddRange(Directory.GetFiles(d, "*.yaml")); foreach (string x in Directory.GetDirectories(d)) if (!Skip.Contains(Path.GetFileName(x), StringComparer.OrdinalIgnoreCase) && (File.GetAttributes(x) & FileAttributes.ReparsePoint) == 0) walk(x); };
            walk(folder);
            foreach (string f in files.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
            {
                stop.ThrowIfCancellationRequested(); s.Files++;
                string rel = f.Substring(folder.TrimEnd('\\', '/').Length + 1), hash = "";
                Action<SigmaRule, string> no = (r, why) => { r.File = rel; r.Hash = hash; r.Problem = why; if (r.Title == "") r.Title = Path.GetFileName(f); s.NotUsed.Add(r); };
                try
                {
                    if (new FileInfo(f).Length > 2 << 20) { no(new SigmaRule(), "The file is larger than 2 MB"); continue; }
                    byte[] b = File.ReadAllBytes(f); hash = Integrity.Hex(b); all.Append(rel).Append(hash).Append('\n');
                    YMap global = null;
                    foreach (object o in Yaml.Documents(Encoding.UTF8.GetString(b)))
                    {
                        var y = o as YMap; if (y == null) { no(new SigmaRule(), "Not a Sigma rule"); continue; }
                        if (y.Str("action") == "global") { global = y; continue; }
                        if (global != null) { no(SigmaRule.Read(y), "Old multi-part rules are not supported"); continue; }
                        SigmaRule r = SigmaRule.Read(y); r.File = rel; r.Hash = hash;
                        try { r.Compile(y); }
                        catch (SigmaRule.NotUsed ex) { if (ex.Quiet) s.OtherSystems++; else no(r, ex.Message); continue; }
                        if (r.Id == "") r.Id = hash.Substring(0, 32).ToLowerInvariant();
                        string first; if (ids.TryGetValue(r.Id, out first)) { no(r, "The same rule ID is already used by " + first); continue; }
                        ids[r.Id] = rel; s.Rules.Add(r);
                    }
                }
                catch (Yaml.Bad ex) { no(new SigmaRule(), "The file could not be understood: " + ex.Message); }
                catch (IOException ex) { no(new SigmaRule(), "The file could not be read: " + ex.Message); }
                catch (UnauthorizedAccessException ex) { no(new SigmaRule(), "The file could not be read: " + ex.Message); }
            }
            s.Hash = Integrity.Hex(Encoding.UTF8.GetBytes(all.ToString()));
            return s;
        }

        readonly Dictionary<string, List<SigmaRule>> pick = new Dictionary<string, List<SigmaRule>>(StringComparer.OrdinalIgnoreCase);
        public void Check(LogEvent e, Action<SigmaRule, LogEvent> hit)
        {
            List<SigmaRule> l; string k = e.Channel + "\n" + e.Id + (e.Whole ? "" : "\ncsv");
            var v = new EventView(e);
            if (!pick.TryGetValue(k, out l))
            {
                var blank = new EventView(new LogEvent { Channel = e.Channel, Id = e.Id, Whole = false });
                l = pick[k] = Rules.Where(r => r.Applies(e.Channel, e.Id)).ToList(); foreach (SigmaRule r in l) r.Seen = true;
                l = pick[k] = l.Where(r => { try { return r.Test(new BlankView(blank)) != Tri.No; } catch (RegexMatchTimeoutException) { return true; } }).ToList();
            }
            foreach (SigmaRule r in l)
            {
                if (r.Problem != null) continue;
                try { Tri t = r.Test(v); if (t == Tri.Yes) { r.Matches++; hit(r, e); } else if (t == Tri.Maybe) r.Unsure++; }
                catch (RegexMatchTimeoutException) { r.Problem = "A search pattern in the rule took too long, so the rule was stopped"; }
            }
        }
    }

    public class BlankView : EventView { public BlankView(EventView v) : base(v.E) { Blank = true; } }
}
