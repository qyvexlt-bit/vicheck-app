using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace VicheckScanner;

// Injected threads, overlays, autostart, crash reports and hardware. Nothing here is ever "detect".
partial class Scanner
{
    [DllImport("kernel32.dll")] static extern nint OpenThread(uint access, bool inherit, int id);
    [DllImport("ntdll.dll")] static extern int NtQueryInformationThread(nint thread, int kind, out nint value, int length, nint returned);

    // Catches injected code even when the cheat erased its program header: its thread starts outside every module.
    void Threads()
    {
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                if (!p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase) ||
                    !p.ProcessName.Contains("GTAProcess", StringComparison.OrdinalIgnoreCase)) continue;
                var process = OpenProcess(0x0400, false, p.Id); // query only
                if (process == 0) { Add("FiveM threads", "info", "Threads could not be read", p.ProcessName); continue; }
                try
                {
                    var found = new HashSet<nint>();
                    var unread = 0;
                    foreach (ProcessThread t in p.Threads)
                    {
                        var thread = OpenThread(0x0040, false, t.Id);
                        if (thread == 0) { unread++; continue; }
                        try
                        {
                            if (NtQueryInformationThread(thread, 9, out var start, nint.Size, 0) != 0 || start == 0) { unread++; continue; }
                            // Committed private memory, so not backed by any file.
                            if (VirtualQueryEx(process, start, out var region, Marshal.SizeOf<Region>()) != 0 &&
                                region.State == 0x1000 && region.Type == 0x20000 && found.Add(region.AllocationBase))
                                Add("FiveM threads", "warn", "Thread running from hidden code",
                                    $"Thread {t.Id} starts at 0x{start:X}, which belongs to no module");
                        }
                        finally { CloseHandle(thread); }
                    }
                    if (unread > 0) Add("FiveM threads", "info", "Some threads could not be read", $"{unread} threads");
                }
                finally { CloseHandle(process); }
            }
    }

    [StructLayout(LayoutKind.Sequential)] struct Box { public int Left, Top, Right, Bottom; }
    delegate bool WindowVisitor(nint window, nint arg);
    [DllImport("user32.dll")] static extern bool EnumWindows(WindowVisitor visit, nint arg);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(nint window);
    [DllImport("user32.dll", EntryPoint = "GetWindowLongPtrW")] static extern nint GetWindowLongPtr(nint window, int index);
    [DllImport("user32.dll")] static extern bool GetWindowRect(nint window, out Box box);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(nint window, out int pid);
    [DllImport("user32.dll")] static extern bool GetWindowDisplayAffinity(nint window, out uint affinity);

    // External cheats draw over the game, and many hide that window from screen sharing.
    void Overlays()
    {
        var suspects = new List<(int Pid, string What)>();
        EnumWindows((window, _) =>
        {
            if (!IsWindowVisible(window)) return true;
            GetWindowThreadProcessId(window, out var pid);
            if (pid == Environment.ProcessId) return true;
            if (GetWindowDisplayAffinity(window, out var affinity) && affinity != 0)
                suspects.Add((pid, "Window hidden from screen capture"));
            const long overlay = 0x8 | 0x20 | 0x80000; // topmost, click-through, layered
            if (((long)GetWindowLongPtr(window, -20) & overlay) == overlay && GetWindowRect(window, out var box) &&
                box.Right - box.Left >= 600 && box.Bottom - box.Top >= 400)
                suspects.Add((pid, "Click-through overlay window"));
            return true;
        }, 0);

        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\";
        var owners = new List<(string Path, string What)>();
        foreach (var (pid, what) in suspects.Distinct())
        {
            try
            {
                using var p = Process.GetProcessById(pid);
                var path = p.MainModule?.FileName;
                if (path is not null && !path.StartsWith(windows, StringComparison.OrdinalIgnoreCase)) owners.Add((path, what));
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception)
            { Add("Overlays", "info", what, $"Owner process {pid} could not be read"); }
        }
        var bad = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Unsigned("Overlays", owners.Select(o => o.Path).Distinct(), (file, _) => { bad.Add(file); return "warn"; });
        foreach (var (path, what) in owners)
            Add("Overlays", bad.Contains(path) || InUserFolder(path) ? "warn" : "info", $"{what}: {Path.GetFileName(path)}", path);
    }

    [GeneratedRegex("^\\s*(?:\"(?<path>[^\"]+)\"|(?<path>.+?\\.exe))", RegexOptions.IgnoreCase)]
    private static partial Regex CommandPath();

    // Programs set to start with Windows.
    void Autostart()
    {
        var risky = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
            foreach (var name in new[] { "Run", "RunOnce" })
            {
                using var key = hive.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\" + name);
                if (key is null) continue;
                foreach (var value in key.GetValueNames())
                {
                    var m = CommandPath().Match(key.GetValue(value)?.ToString() ?? "");
                    if (!m.Success) continue;
                    var path = m.Groups["path"].Value;
                    Check("Autostart", path);
                    if (InUserFolder(path) && File.Exists(path)) risky.Add(path);
                }
            }
        var startup = Environment.GetFolderPath(Environment.SpecialFolder.Startup);
        if (Directory.Exists(startup))
            foreach (var file in Directory.GetFiles(startup)) Check("Autostart", file);
        Unsigned("Autostart", risky);
    }

    [GeneratedRegex("^(?<name>.+?\\.exe)\\.\\d+\\.dmp$", RegexOptions.IgnoreCase)]
    private static partial Regex DumpName();

    [GeneratedRegex("^App(?:Crash|Hang)_(?<name>.+?\\.exe)_", RegexOptions.IgnoreCase)]
    private static partial Regex ReportName();

    // Recent files and crash reports keep names of deleted programs. Only rule matches leave this PC.
    void Leftovers()
    {
        var recent = Environment.GetFolderPath(Environment.SpecialFolder.Recent);
        if (Directory.Exists(recent))
            foreach (var file in Directory.GetFiles(recent, "*.lnk"))
                Matches("Recent and crashes", Path.GetFileNameWithoutExtension(file), "Opened", File.GetLastWriteTimeUtc(file));

        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var dumps = Path.Combine(local, "CrashDumps");
        if (Directory.Exists(dumps))
            foreach (var file in Directory.GetFiles(dumps, "*.dmp"))
                if (DumpName().Match(Path.GetFileName(file)) is { Success: true } m)
                    Matches("Recent and crashes", m.Groups["name"].Value, "Crashed", File.GetLastWriteTimeUtc(file));

        foreach (var root in new[] { local, Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData) })
            foreach (var queue in new[] { "ReportArchive", "ReportQueue" })
            {
                var dir = Path.Combine(root, "Microsoft", "Windows", "WER", queue);
                if (!Directory.Exists(dir)) continue;
                foreach (var report in Directory.GetDirectories(dir))
                    if (ReportName().Match(Path.GetFileName(report)) is { Success: true } m)
                        Matches("Recent and crashes", m.Groups["name"].Value, "Crashed", Directory.GetLastWriteTimeUtc(report));
            }
    }

    // Only threats that Defender itself named as cheats or hack tools.
    void DefenderHistory()
    {
        foreach (var parts in PowerShell("Get-MpThreat | ForEach-Object { \"$($_.ThreatName)|$($_.Resources -join '; ')\" }")
            .Select(l => l.Split('|', 2)).Where(p => p.Length == 2))
            if (new[] { "HackTool", "GameHack", "Cheat" }.Any(w => parts[0].Contains(w, StringComparison.OrdinalIgnoreCase)))
                Add("Defender history", "warn", parts[0], parts[1]);
    }

    // Vendor and product only: no revision, subsystem or serial number.
    static string ChipId(string key) => string.Join('&', key.Split('&').Take(2));

    // DMA cards and mouse emulators. These are hints only: the same chips exist in normal hardware.
    void Hardware()
    {
        using var pci = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\PCI");
        foreach (var id in (pci?.GetSubKeyNames() ?? []).Select(ChipId).Distinct())
            if (id.StartsWith("VEN_10EE", StringComparison.OrdinalIgnoreCase))
                Add("Hardware", "warn", "Xilinx FPGA card (common in DMA cheats)", id);
        using var usb = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Enum\USB");
        foreach (var id in (usb?.GetSubKeyNames() ?? []).Select(ChipId).Distinct())
            if (new[] { "VID_2341", "VID_1B4F", "VID_2E8A" }.Any(v => id.StartsWith(v, StringComparison.OrdinalIgnoreCase)))
                Add("Hardware", "info", "Programmable USB board was connected (can emulate a mouse)", id);
    }
}
