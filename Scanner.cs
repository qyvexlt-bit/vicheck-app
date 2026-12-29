using System.Diagnostics;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace VicheckScanner;

class Scanner(List<Rule> rules)
{
    readonly List<Finding> findings = [];
    readonly Dictionary<string, string?> hashes = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> seen = [];

    public List<Finding> Run(IProgress<(int, string)> progress)
    {
        (string Name, Action Scan)[] modules =
        [
            ("Processes", Processes), ("FiveM modules", Modules), ("FiveM folders", Folders),
            ("Prefetch", Prefetch), ("BAM", Bam), ("UserAssist", UserAssist),
            ("Recycle Bin", RecycleBin), ("Drivers", Drivers), ("DNS cache", Dns), ("Trace cleaning", Cleaning)
        ];
        for (var i = 0; i < modules.Length; i++)
        {
            progress.Report((i * 100 / modules.Length, modules[i].Name));
            try { modules[i].Scan(); }
            catch (Exception e) { Add(modules[i].Name, "info", "Module failed", e.Message); }
        }
        progress.Report((100, "Scan complete"));
        return findings;
    }

    // Removes the Windows account name from anything that gets uploaded.
    static string Redact(string s)
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return profile.Length > 0 ? s.Replace(profile, "%USERPROFILE%", StringComparison.OrdinalIgnoreCase) : s;
    }

    void Add(string category, string severity, string title, string detail, DateTimeOffset? time = null)
    {
        var f = new Finding(category, severity, Cut(Redact(title), 200), Cut(Redact(detail), 500), time);
        // Keep the last 1000 slots for warn and detect, so file listings cannot crowd them out.
        if (findings.Count < (severity == "info" ? 4000 : 5000) && seen.Add($"{category}|{title}|{detail}|{time}")) findings.Add(f);
    }

    static string Cut(string s, int max) => s.Length <= max ? s : s[..max];

    void Check(string category, string path, DateTimeOffset? time = null, bool hash = true)
    {
        var name = Path.GetFileName(path);
        foreach (var r in rules)
        {
            var hit = r.Type switch
            {
                "filename" => FileSystemName.MatchesSimpleExpression(r.Value, name),
                "process" => Stem(r.Value).Equals(Stem(name), StringComparison.OrdinalIgnoreCase),
                "sha256" => hash && r.Value.Equals(Hash(path), StringComparison.OrdinalIgnoreCase),
                _ => false
            };
            if (hit) Add(category, r.Severity, name, $"Matched {r.Type} rule '{r.Value}': {path}", time);
        }
    }

    static string Stem(string s) => s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? s[..^4] : s;

    string? Hash(string path)
    {
        if (hashes.TryGetValue(path, out var h)) return h;
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            h = s.Length <= 200_000_000 ? Convert.ToHexString(SHA256.HashData(s)) : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { h = null; }
        return hashes[path] = h;
    }

    void Processes()
    {
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                string path;
                try { path = p.MainModule?.FileName ?? p.ProcessName + ".exe"; }
                catch { path = p.ProcessName + ".exe"; }
                Check("Processes", path, hash: Path.IsPathRooted(path));
            }
    }

    void Modules()
    {
        var found = false;
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                if (!p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase)) continue;
                found = true;
                try { foreach (ProcessModule m in p.Modules) Check("FiveM modules", m.FileName); }
                catch (Exception e) { Add("FiveM modules", "info", $"Could not read {p.ProcessName}", e.Message); }
            }
        if (!found) Add("FiveM modules", "info", "FiveM is not running", "No modules to inspect.");
    }

    void Folders()
    {
        var app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FiveM", "FiveM.app");
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var dir in new[] { "plugins", "mods" }.Select(d => Path.Combine(app, d)))
        {
            if (!Directory.Exists(dir)) { Add("FiveM folders", "info", "Folder not found", dir); continue; }
            foreach (var file in Directory.EnumerateFiles(dir, "*", options))
            {
                var info = new FileInfo(file);
                Add("FiveM folders", "info", info.Name, $"{file} ({info.Length} bytes)", info.LastWriteTimeUtc);
                Check("FiveM folders", file, info.LastWriteTimeUtc);
            }
        }
    }

    void Prefetch()
    {
        var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Prefetch");
        foreach (var file in Directory.GetFiles(dir, "*.pf"))
        {
            var name = Path.GetFileNameWithoutExtension(file);
            var dash = name.LastIndexOf('-');
            Check("Prefetch", dash > 0 ? name[..dash] : name, File.GetLastWriteTimeUtc(file), false);
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    static extern uint QueryDosDevice(string device, StringBuilder target, int max);

    static DateTimeOffset? FileTime(byte[] data, int offset)
    {
        if (data.Length < offset + 8) return null;
        var t = BitConverter.ToInt64(data, offset);
        return t > 0 && t < DateTime.MaxValue.ToFileTimeUtc() ? DateTimeOffset.FromFileTime(t) : null;
    }

    void Bam()
    {
        var drives = new Dictionary<string, string>();
        foreach (var d in DriveInfo.GetDrives())
        {
            var letter = d.Name[..2];
            var target = new StringBuilder(512);
            if (QueryDosDevice(letter, target, target.Capacity) > 0) drives[target + @"\"] = letter + @"\";
        }
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\bam\State\UserSettings")
            ?? throw new InvalidOperationException("BAM key not found.");
        var sid = WindowsIdentity.GetCurrent().User!.Value;
        using var key = root.OpenSubKey(sid) ?? throw new InvalidOperationException("No BAM data for this user.");
        foreach (var value in key.GetValueNames())
        {
            if (!value.Contains('\\') || key.GetValue(value) is not byte[] data) continue;
            var path = value;
            foreach (var (device, letter) in drives)
                if (path.StartsWith(device, StringComparison.OrdinalIgnoreCase)) path = letter + path[device.Length..];
            Check("BAM", path, FileTime(data, 0));
        }
    }

    void UserAssist()
    {
        using var root = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist")
            ?? throw new InvalidOperationException("UserAssist key not found.");
        foreach (var guid in root.GetSubKeyNames())
        {
            using var count = root.OpenSubKey(guid + @"\Count");
            if (count is null) continue;
            foreach (var value in count.GetValueNames())
            {
                var path = string.Concat(value.Select(c =>
                    char.IsAsciiLetter(c) ? (char)((c | 32) <= 'm' ? c + 13 : c - 13) : c));
                Check("UserAssist", path, count.GetValue(value) is byte[] d ? FileTime(d, 60) : null);
            }
        }
    }

    void RecycleBin()
    {
        var sid = WindowsIdentity.GetCurrent().User!.Value;
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
        {
            var dir = Path.Combine(drive.Name, "$Recycle.Bin", sid);
            if (!Directory.Exists(dir)) continue;
            foreach (var meta in Directory.GetFiles(dir, "$I*"))
            {
                var d = File.ReadAllBytes(meta);
                if (d.Length < 28) continue;
                var start = BitConverter.ToInt64(d, 0) == 2 ? 28 : 24;
                var original = Encoding.Unicode.GetString(d, start, (d.Length - start) & ~1).TrimEnd('\0');
                // Only rule matches are reported; other deleted file names stay on this PC.
                Check("Recycle Bin", original, FileTime(d, 16), false);
            }
        }
    }

    static string[] PowerShell(string script)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false, CreateNoWindow = true,
            RedirectStandardOutput = true, StandardOutputEncoding = Encoding.UTF8
        };
        foreach (var a in new[] { "-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference='Stop';[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script + "\nexit 0" })
            info.ArgumentList.Add(a);
        using var p = Process.Start(info)!;
        var output = p.StandardOutput.ReadToEndAsync();
        if (!p.WaitForExit(120_000)) { p.Kill(true); throw new TimeoutException("System query timed out."); }
        if (p.ExitCode != 0) throw new InvalidOperationException("System query failed.");
        return output.Result.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    }

    void Drivers()
    {
        // Get-AuthenticodeSignature also validates catalog-signed Windows drivers.
        var lines = PowerShell("""
            Get-CimInstance Win32_SystemDriver -Filter "State='Running'" | ForEach-Object {
              $p = $_.PathName -replace '^\\\?\?\\','' -replace '^\\SystemRoot',$env:SystemRoot -replace '^System32',"$env:SystemRoot\System32"
              if ($p -and (Test-Path -LiteralPath $p)) { "$((Get-AuthenticodeSignature -LiteralPath $p).Status)|$p" }
            }
            """);
        foreach (var parts in lines.Select(l => l.Split('|', 2)).Where(p => p.Length == 2))
        {
            if (parts[0] != "Valid")
                Add("Drivers", "warn", Path.GetFileName(parts[1]), $"Signature {parts[0]}: {parts[1]}");
            Check("Drivers", parts[1]);
        }
    }

    void Dns()
    {
        foreach (var host in PowerShell("Get-DnsClientCache | ForEach-Object Entry").Distinct())
            foreach (var r in rules.Where(r => r.Type == "domain"))
                if (host.Equals(r.Value, StringComparison.OrdinalIgnoreCase) ||
                    host.EndsWith("." + r.Value, StringComparison.OrdinalIgnoreCase))
                    Add("DNS cache", r.Severity, host, $"Matched domain rule '{r.Value}'");
    }

    void Cleaning()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters");
        if (key?.GetValue("EnablePrefetcher") is 0)
            Add("Trace cleaning", "warn", "Prefetch disabled", "EnablePrefetcher = 0");

        foreach (var line in PowerShell("""
            foreach ($f in @{LogName='Security';Id=1102}, @{LogName='System';Id=104}) {
              try { $e = Get-WinEvent -FilterHashtable $f -MaxEvents 1; "log|$($f.LogName)|$($e.TimeCreated.ToString('o'))" }
              catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
            }
            Get-Service EventLog,SysMain,DiagTrack,DPS -ErrorAction SilentlyContinue |
              Where-Object Status -ne 'Running' | ForEach-Object { "service|$($_.Name)|$($_.Status)" }
            """))
        {
            var p = line.Split('|');
            if (p[0] == "log")
                Add("Trace cleaning", "warn", $"{p[1]} event log was cleared", "Most recent clear event",
                    DateTimeOffset.TryParse(p[2], out var t) ? t : null);
            else Add("Trace cleaning", "warn", $"Service not running: {p[1]}", p[2]);
        }
    }
}
