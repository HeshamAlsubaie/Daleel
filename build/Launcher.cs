using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

[assembly: AssemblyTitle("Daleel - Windows Artifacts Collector")]
[assembly: AssemblyProduct("Daleel")]
[assembly: AssemblyCompany("Hesham Alsubaie and Abdulaziz Alrowaydan")]
[assembly: AssemblyCopyright("Copyright (c) 2026 Hesham Alsubaie and Abdulaziz Alrowaydan. MIT License.")]
[assembly: AssemblyVersion("1.0.9.0")]
[assembly: AssemblyFileVersion("1.0.9.0")]

class Program
{
    static string Quote(string s)
    {
        if (s.Length > 0 && s.IndexOfAny(new[] { ' ', '\t', '"' }) < 0) return s;
        var sb = new StringBuilder("\"");
        int bs = 0;
        foreach (char c in s)
        {
            if (c == '\\') { bs++; continue; }
            if (c == '"') { sb.Append('\\', bs * 2 + 1); sb.Append('"'); bs = 0; continue; }
            sb.Append('\\', bs); bs = 0; sb.Append(c);
        }
        sb.Append('\\', bs * 2);
        sb.Append('"');
        return sb.ToString();
    }

    [System.Runtime.InteropServices.DllImport("kernel32.dll")]
    static extern uint GetConsoleProcessList(uint[] list, uint count);

    static bool OwnsConsole()
    {
        try { return GetConsoleProcessList(new uint[4], 4) <= 1; } catch { return false; }
    }

    static bool IsAdmin()
    {
        var id = System.Security.Principal.WindowsIdentity.GetCurrent();
        return new System.Security.Principal.WindowsPrincipal(id).IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
    }

    static int Main(string[] args)
    {
        bool noElevate = Array.Exists(args, a => a.Equals("-NoElevate", StringComparison.OrdinalIgnoreCase));
        if (!noElevate && !IsAdmin())
        {
            var sbArgs = new StringBuilder();
            foreach (string a in args) sbArgs.Append(Quote(a)).Append(' ');
            try
            {
                var el = new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, sbArgs.ToString())
                { UseShellExecute = true, Verb = "runas", WorkingDirectory = Environment.CurrentDirectory };
                Process.Start(el);
                return 0;
            }
            catch
            {
                Console.WriteLine("[!] Elevation cancelled - continuing without Administrator (limited collection).");
            }
        }
        args = Array.FindAll(args, a => !a.Equals("-NoElevate", StringComparison.OrdinalIgnoreCase));

        string tmp = Path.Combine(Path.GetTempPath(), "Daleel_run_" + Guid.NewGuid().ToString("N").Substring(0, 8));
        try
        {
            Directory.CreateDirectory(tmp);
            string ps1 = Path.Combine(tmp, "Daleel.ps1");
            using (Stream s = Assembly.GetExecutingAssembly().GetManifestResourceStream("Daleel.ps1"))
            using (FileStream f = File.Create(ps1)) { s.CopyTo(f); }

            string sysDir = Environment.SystemDirectory;
            if (!Environment.Is64BitProcess && Environment.Is64BitOperatingSystem)
                sysDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Sysnative");
            string psExe = Path.Combine(sysDir, @"WindowsPowerShell\v1.0\powershell.exe");
            if (!File.Exists(psExe)) psExe = "powershell.exe";

            var cmd = new StringBuilder();
            cmd.Append("-NoProfile -ExecutionPolicy Bypass -File ").Append(Quote(ps1));
            bool hasOut = false;
            foreach (string a in args) if (a.Equals("-OutputPath", StringComparison.OrdinalIgnoreCase)) hasOut = true;
            if (!hasOut)
            {
                string outDir = Path.Combine(AppDomain.CurrentDomain.BaseDirectory.TrimEnd(new char[] { '\\' }), "Daleel_Output");
                cmd.Append(" -OutputPath ").Append(Quote(outDir));
            }
            foreach (string a in args) cmd.Append(' ').Append(Quote(a));

            var psi = new ProcessStartInfo(psExe, cmd.ToString()) { UseShellExecute = false };
            bool pause = OwnsConsole();
            int code;
            using (Process p = Process.Start(psi)) { p.WaitForExit(); code = p.ExitCode; }
            if (pause) { Console.WriteLine(); Console.WriteLine("Press Enter to close..."); Console.ReadLine(); }
            return code;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("[-] Daleel launcher error: " + ex.Message);
            Console.WriteLine("Press Enter to exit..."); Console.ReadLine();
            return 1;
        }
        finally
        {
            try { Directory.Delete(tmp, true); } catch { }
        }
    }
}
