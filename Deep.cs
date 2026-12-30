using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace VicheckScanner;

// Traces that survive after a cheat is closed, renamed or deleted.
partial class Scanner
{
    // Windows 11 writes one "path|time" line for every program started from Explorer.
    void LaunchLog()
    {
        var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), @"appcompat\pca\PcaAppLaunchDic.txt");
        if (!File.Exists(file)) return; // Windows 10 does not have it.
        foreach (var line in File.ReadLines(file))
        {
            var parts = line.Split('|', 2);
            if (parts.Length != 2) continue;
            DateTimeOffset? time = DateTime.TryParse(parts[1], System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var t) ? new DateTimeOffset(t) : null;
            Check("Launch log", parts[0], time);
            Deleted("Launch log", parts[0], time);
        }
    }

    // The application compatibility cache lists programs Windows has seen, including deleted ones.
    void ShimCache()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\AppCompatCache");
        if (key?.GetValue("AppCompatCache") is not byte[] data || data.Length < 4)
            throw new InvalidOperationException("ShimCache not found.");
        // Windows 10 and 11: a header, then entries marked "10ts".
        var at = BitConverter.ToInt32(data, 0);
        while (at >= 0 && at + 14 <= data.Length && data.AsSpan(at, 4).SequenceEqual("10ts"u8))
        {
            var size = BitConverter.ToInt32(data, at + 8);
            var pathLength = BitConverter.ToUInt16(data, at + 12);
            if (size <= 0 || size > data.Length - at - 12 || pathLength + 10 > size) break;
            var path = Encoding.Unicode.GetString(data, at + 14, pathLength).Replace(@"\??\", "");
            // The stored time is when the file was last changed, not when it ran.
            var time = FileTime(data, at + 14 + pathLength);
            if (Path.IsPathRooted(path)) Check("ShimCache", path, time);
            at += 12 + size;
        }
    }

    [GeneratedRegex("^\\d+,\"(?<name>[^\"]*)\",\\d+,0x(?<reason>[0-9a-fA-F]+),\"[^\"]*\",\"(?<time>[^\"]*)\"")]
    private static partial Regex JournalLine();

    // The NTFS change journal remembers deleted and renamed files. Only rule matches leave this PC.
    void Journal()
    {
        const uint deleted = 0x200, oldName = 0x1000;
        var drive = Path.GetPathRoot(Environment.SystemDirectory)!.TrimEnd('\\');
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "fsutil.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true
        };
        foreach (var a in new[] { "usn", "readjournal", drive, "csv" }) info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        // A large journal can take minutes. Stop after 90 seconds and say so.
        var clock = Stopwatch.StartNew();
        var read = 0L;
        while (p.StandardOutput.ReadLine() is { } line)
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(90))
            {
                p.Kill();
                Add("Deleted and renamed", "info", "Journal only partly read", "Stopped after 90 seconds. The newest entries may be missing.");
                return;
            }
            var m = JournalLine().Match(line);
            if (!m.Success) continue;
            // The first entry is the oldest one kept.
            if (++read == 1 && DateTimeOffset.TryParse(m.Groups["time"].Value, out var first) && DateTimeOffset.Now - first is { TotalMinutes: >= 0 and < 60 })
                Add("Trace cleaning", "warn", "Change journal is very new", "Its oldest entry is under an hour old. It may have been deleted.", first);
            var reason = Convert.ToUInt32(m.Groups["reason"].Value, 16);
            if ((reason & (deleted | oldName)) == 0) continue;
            var name = m.Groups["name"].Value;
            if (Path.GetExtension(name).ToLowerInvariant() is not (".exe" or ".dll" or ".sys" or ".asi" or ".lua" or ".jar" or ".zip" or ".rar" or ".7z")) continue;
            Matches("Deleted and renamed", name, (reason & deleted) != 0 ? "Deleted" : "Renamed",
                DateTimeOffset.TryParse(m.Groups["time"].Value, out var t) ? t : null);
        }
        p.WaitForExit();
        if (p.ExitCode != 0 || read == 0)
            Add("Deleted and renamed", "info", "Change journal not readable", "No entries could be read. It may be turned off or deleted.");
    }

    // A name without a file: only name rules and known tools can match.
    void Matches(string category, string name, string what, DateTimeOffset? time)
    {
        foreach (var r in rules)
            if ((r.Type == "filename" && System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(r.Value, name)) ||
                (r.Type == "process" && Stem(r.Value).Equals(Stem(name), StringComparison.OrdinalIgnoreCase)))
                Add(category, r.Severity, $"{what}: {name}", $"Matched {r.Type} rule '{r.Value}'", time);
        if (Tools.TryGetValue(Stem(name), out var tool))
            Add(category, tool.Severity, $"{what} known tool: {name}", tool.Note, time);
    }

    [StructLayout(LayoutKind.Sequential)]
    struct Region
    {
        public nint BaseAddress, AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public nint Size;
        public uint State, Protect, Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)] static extern nint OpenProcess(uint access, bool inherit, int id);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(nint handle);
    [DllImport("kernel32.dll")] static extern nint VirtualQueryEx(nint process, nint address, out Region region, nint length);
    [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(nint process, nint address, byte[] buffer, nint size, out nint read);

    // Manually mapped DLLs never show up in the module list. They leave a program header
    // in private memory. Script engines also use private executable memory, but without one.
    void Memory()
    {
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                if (!p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase) ||
                    !p.ProcessName.Contains("GTAProcess", StringComparison.OrdinalIgnoreCase)) continue;
                var handle = OpenProcess(0x0400 | 0x0010, false, p.Id); // query and read only
                if (handle == 0) { Add("FiveM memory", "info", "Memory could not be read", p.ProcessName); continue; }
                try
                {
                    var found = new HashSet<nint>();
                    var said = new HashSet<string>();
                    var budget = 512_000_000L;
                    var header = new byte[0x1000];
                    nint address = 0;
                    var clock = Stopwatch.StartNew();
                    while (clock.Elapsed < TimeSpan.FromSeconds(60) &&
                           VirtualQueryEx(handle, address, out var region, Marshal.SizeOf<Region>()) != 0 && region.Size > 0)
                    {
                        // Committed, private, executable.
                        if (region.State == 0x1000 && region.Type == 0x20000 && (region.Protect & 0xF0) != 0 &&
                            !found.Contains(region.AllocationBase) &&
                            ReadProcessMemory(handle, region.AllocationBase, header, header.Length, out var got) && got == header.Length &&
                            IsProgramHeader(header))
                        {
                            found.Add(region.AllocationBase);
                            Add("FiveM memory", "warn", "Hidden module in FiveM",
                                $"Program image with no file at 0x{region.AllocationBase:X}, {region.Size / 1024} KB executable");
                        }
                        // Read what runnable private memory says, for staff strings and inside hidden modules.
                        var hidden = found.Contains(region.AllocationBase);
                        if (region.State == 0x1000 && region.Type == 0x20000 && (region.Protect & 0xF0) != 0 && (region.Protect & 0x100) == 0 &&
                            (hidden || rules.Any(r => r.Type == "string")) && budget > 0)
                        {
                            var data = new byte[(int)Math.Min(region.Size, 8_000_000)];
                            if (ReadProcessMemory(handle, region.BaseAddress, data, data.Length, out _))
                            {
                                budget -= data.Length;
                                var (cheats, strings) = MemoryText(data, hidden);
                                if (cheats.Count >= 2 && said.Add("words" + region.AllocationBase))
                                    Add("FiveM memory", "warn", "Cheat features in a hidden module",
                                        $"At 0x{region.AllocationBase:X}: {string.Join(", ", cheats.Take(6))}");
                                foreach (var r in strings.Where(r => said.Add(r.Value)))
                                    Add("FiveM memory", r.Severity, "String found in FiveM memory", $"'{r.Value}' at 0x{region.BaseAddress:X}");
                            }
                        }
                        var next = region.BaseAddress + region.Size;
                        if (next <= address) break;
                        address = next;
                    }
                }
                finally { CloseHandle(handle); }
            }
    }

    static bool IsProgramHeader(byte[] h)
    {
        if (BitConverter.ToUInt16(h, 0) != 0x5A4D) return false;
        var pe = BitConverter.ToInt32(h, 60);
        return pe > 0 && pe <= h.Length - 4 && BitConverter.ToUInt32(h, pe) == 0x4550;
    }
}
