using System.Diagnostics;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;

namespace VicheckScanner;

partial class Scanner(List<Rule> rules, string? gameId = null)
{
    readonly Game game = Game.From(gameId);
    readonly List<Finding> findings = [];
    readonly Dictionary<string, string?> hashes = new(StringComparer.OrdinalIgnoreCase);
    readonly HashSet<string> seen = [];

    public List<Finding> Run(IProgress<(int, string)> progress)
    {
        (string Name, Action Scan)[] modules =
        [
            ("Processes", Processes), ("FiveM modules", Modules), ("FiveM memory", Memory), ("FiveM folders", Folders), ("FiveM data", () => GameData(FiveMRoots())),
            ("Prefetch", Prefetch), ("BAM", Bam), ("ShimCache", ShimCache), ("Launch log", LaunchLog), ("Deleted and renamed", Journal), ("UserAssist", UserAssist),
            ("Recycle Bin", RecycleBin), ("User folders", UserFolders), ("Discord downloads", DiscordDownloads), ("Defender", Defender), ("Boot security", BootSecurity), ("Drivers", Drivers), ("DNS cache", Dns), ("Trace cleaning", Cleaning),
            ("Program history", History), ("Vulnerable drivers", VulnerableDrivers),
            ("FiveM threads", Threads), ("Overlays", Overlays), ("Autostart", Autostart), ("Recent and crashes", Leftovers),
            ("Defender history", DefenderHistory), ("Hardware", Hardware),
            ("File contents", Contents), ("Archives", Archives), ("Download sources", DownloadSources), ("Command history", CommandHistory), ("Injection points", Injection)
        ];
        // FiveM gets everything, Minecraft included. Other games get their own checks only.
        modules = game.Id == "fivem"
            ? [.. modules, ("FiveM scripts", Scripts), ("FiveM loaders", ProxyDlls), ("Minecraft", Minecraft), ("Recoil scripts", RecoilScripts)]
            : [.. modules.Where(m => !m.Name.StartsWith("FiveM")), (game.Name, game.Id switch { "minecraft" => Minecraft, "roblox" => Roblox, _ => (Action)RecoilScripts })];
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

    void Add(string category, string severity, string title, string detail, DateTimeOffset? time = null, string? file = null)
    {
        // Flagged files carry a fingerprint, so staff can look them up.
        var sha = severity != "info" && file is not null && File.Exists(file) ? Hash(file) : null;
        var f = new Finding(category, severity, Cut(Redact(title), 200), Cut(Redact(detail), 500), time, sha);
        // Keep the last 1000 slots for warn and detect, so file listings cannot crowd them out.
        if (findings.Count < (severity == "info" ? 4000 : 5000) && seen.Add($"{category}|{title}|{detail}|{time}")) findings.Add(f);
    }

    static string Cut(string s, int max) => s.Length <= max ? s : s[..max];

    bool IsOwn(string path)
    {
        var own = Environment.ProcessPath;
        if (own is null) return false;
        if (path.Equals(own, StringComparison.OrdinalIgnoreCase)) return true;
        if (path.StartsWith(Path.Combine(Path.GetTempPath(), ".net", "VicheckScanner") + @"\", StringComparison.OrdinalIgnoreCase)) return true;
        if (!Path.GetFileName(path).StartsWith("VicheckScanner", StringComparison.OrdinalIgnoreCase)) return false;
        return !File.Exists(path) || (Hash(path) is { } h && h == Hash(own));
    }

    // Tools worth a look even before staff add any rules. Never "detect": staff decide that.
    static readonly Dictionary<string, (string Severity, string Note)> Tools = new(StringComparer.OrdinalIgnoreCase)
    {
        ["kdmapper"] = ("warn", "loads unsigned kernel drivers"),
        ["extreme injector v3"] = ("warn", "DLL injector"),
        ["xenos"] = ("warn", "DLL injector"),
        ["xenos64"] = ("warn", "DLL injector"),
        ["cheatengine-x86_64"] = ("warn", "Cheat Engine memory editor"),
        ["cheatengine-x86_64-sse4-avx2"] = ("warn", "Cheat Engine memory editor"),
        ["ksdumper"] = ("warn", "dumps protected process memory"),
        ["ksdumperclient"] = ("warn", "dumps protected process memory"),
        ["drvmap"] = ("warn", "loads unsigned kernel drivers"),
        ["eulen"] = ("warn", "FiveM cheat loader"),
        ["redengine"] = ("warn", "FiveM cheat loader"),
        ["systeminformer"] = ("info", "process tool, also used by normal users"),
        ["processhacker"] = ("info", "process tool, also used by normal users"),
        ["x64dbg"] = ("info", "debugger, also used by developers"),
        ["susano"] = ("warn", "FiveM cheat"),
        ["modest-menu"] = ("warn", "GTA mod menu"),
        ["reclass.net"] = ("warn", "game memory analysis tool"),
        ["gh injector - x64"] = ("warn", "DLL injector"),
        ["gh injector - x86"] = ("warn", "DLL injector"),
        ["extremeinjector"] = ("warn", "DLL injector"),
        ["cheatengine-i386"] = ("warn", "Cheat Engine memory editor"),
        ["kdu"] = ("warn", "loads unsigned kernel drivers"),
        ["ccleaner64"] = ("info", "history cleaner, common on normal PCs"),
        ["jjsploit"] = ("warn", "Roblox executor"),
        ["krnl"] = ("warn", "Roblox executor"),
        ["fluxus"] = ("warn", "Roblox executor"),
        ["solara"] = ("warn", "Roblox executor"),
        ["synapse x"] = ("warn", "Roblox executor"),
        ["tzproject"] = ("warn", "FiveM cheat"),
        ["tzx"] = ("warn", "FiveM cheat"),
        ["keyser"] = ("warn", "FiveM cheat"),
        ["skript.gg"] = ("warn", "FiveM cheat"),
        ["hxsoftwares"] = ("warn", "FiveM cheat"),
        ["bleachbit"] = ("info", "history cleaner"),
        ["privazer"] = ("info", "history cleaner")
    };

    void KnownTool(string category, string name, string path, DateTimeOffset? time)
    {
        if (Tools.TryGetValue(Stem(name), out var tool))
            Add(category, tool.Severity, "Known tool: " + name, $"{tool.Note}: {path}", time, path);
    }

    void Check(string category, string path, DateTimeOffset? time = null, bool hash = true)
    {
        if (IsOwn(path)) return;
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
            if (hit) Add(category, r.Severity, name, $"Matched {r.Type} rule '{r.Value}': {path}", time, path);
        }

        KnownTool(category, name, path, time);
        // Renamed programs keep their original name in the version resource.
        if (Path.GetExtension(path).ToLowerInvariant() is not (".exe" or ".dll" or ".sys") || !File.Exists(path)) return;
        string? original;
        try { original = FileVersionInfo.GetVersionInfo(path).OriginalFilename; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return; }
        if (string.IsNullOrWhiteSpace(original) || original.Equals(name, StringComparison.OrdinalIgnoreCase)) return;
        KnownTool(category, original, path, time);
        foreach (var r in rules)
            if ((r.Type == "filename" && FileSystemName.MatchesSimpleExpression(r.Value, original)) ||
                (r.Type == "process" && Stem(r.Value).Equals(Stem(original), StringComparison.OrdinalIgnoreCase)))
                Add(category, r.Severity, "Renamed file: " + name, $"Original name '{original}' matched '{r.Value}': {path}", time, path);
    }

    static IEnumerable<string> UserFiles(params string[] extensions)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        return UserDirs().Where(Directory.Exists).SelectMany(d => Directory.EnumerateFiles(d, "*", options)
            .Where(f => extensions.Contains(Path.GetExtension(f).ToLowerInvariant())).Take(3000));
    }

    void History()
    {
        foreach (var keyName in new[] {
            @"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            @"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store" })
        {
            using var key = Registry.CurrentUser.OpenSubKey(keyName);
            if (key is null) continue;
            foreach (var value in key.GetValueNames())
            {
                var path = value.Replace(".FriendlyAppName", "").Replace(".ApplicationCompany", "");
                if (!Path.IsPathRooted(path)) continue;
                Check("Program history", path);
                Deleted("Program history", path, null);
            }
        }
    }

    // Drivers that are often abused to load cheats. Some also ship with legitimate tools.
    void VulnerableDrivers()
    {
        var known = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["iqvw64e.sys"] = "Intel diagnostics driver, used by kdmapper",
            ["capcom.sys"] = "Capcom driver, allows kernel code execution",
            ["gdrv.sys"] = "Gigabyte driver, also installed by Gigabyte tools",
            ["rtcore64.sys"] = "MSI Afterburner driver, common on normal PCs",
            ["dbutil_2_3.sys"] = "Dell firmware driver with a known flaw",
            ["dbk64.sys"] = "Cheat Engine driver",
            ["winring0x64.sys"] = "WinRing0 driver, also used by monitoring tools",
            ["physmem.sys"] = "driver that exposes physical memory"
        };
        void Report(string path, string source)
        {
            var name = Path.GetFileName(path.Trim('"'));
            if (known.TryGetValue(name, out var note))
                Add("Vulnerable drivers", name.ToLowerInvariant() is "rtcore64.sys" or "winring0x64.sys" ? "info" : "warn", name, $"{note}. {source}: {path}");
        }
        using var services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        foreach (var service in services?.GetSubKeyNames() ?? [])
        {
            try
            {
                using var key = services!.OpenSubKey(service);
                if (key?.GetValue("ImagePath") is string image) Report(image, "Driver service");
            }
            catch (System.Security.SecurityException) { }
        }
        foreach (var file in UserFiles(".sys")) Report(file, "File");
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

    static string[] UserDirs()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        return [Path.Combine(home, "Downloads"), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Path.GetTempPath().TrimEnd('\\')];
    }

    static bool InUserFolder(string path) =>
        UserDirs().Any(d => path.StartsWith(d + @"\", StringComparison.OrdinalIgnoreCase));

    // True when a staff rule or the known tool list names this file.
    bool Named(string name) => Tools.ContainsKey(Stem(name)) || rules.Any(r =>
        (r.Type == "filename" && FileSystemName.MatchesSimpleExpression(r.Value, name)) ||
        (r.Type == "process" && Stem(r.Value).Equals(Stem(name), StringComparison.OrdinalIgnoreCase)));

    void Deleted(string category, string path, DateTimeOffset? time)
    {
        if (!IsOwn(path) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && InUserFolder(path) && !File.Exists(path) && Named(Path.GetFileName(path)))
            Add(category, "info", "Ran, then deleted: " + Path.GetFileName(path), path, time);
    }

    void Unsigned(string category, IEnumerable<string> paths, Func<string, string, string>? severity = null)
    {
        var list = paths.Where(p => !IsOwn(p)).ToArray();
        if (list.Length == 0) return;
        var temp = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(temp, list);
            var script = "Get-Content -LiteralPath '" + temp.Replace("'", "''") + "' -Encoding UTF8 | ForEach-Object { try { \"$((Get-AuthenticodeSignature -LiteralPath $_).Status)|$_\" } catch {} }";
            foreach (var parts in PowerShell(script).Select(l => l.Split('|', 2)).Where(p => p.Length == 2 && p[0] != "Valid"))
                Add(category, severity?.Invoke(parts[1], parts[0]) ?? "warn", "Unsigned file: " + Path.GetFileName(parts[1]), $"Signature {parts[0]}: {parts[1]}", file: parts[1]);
        }
        finally { File.Delete(temp); }
    }

    // Only rule matches are reported from these folders.
    void UserFolders()
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var dir in UserDirs().Where(Directory.Exists))
            foreach (var file in Directory.EnumerateFiles(dir, "*", options)
                .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".exe" or ".dll" or ".asi" or ".sys" or ".lua" or ".jar" or ".zip" or ".rar")
                .Take(3000))
                Check("User folders", file, File.GetLastWriteTimeUtc(file));
    }

    // Downloads from Discord, listed only when a rule or the known tool list names them.
    void DiscordDownloads()
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 3, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        foreach (var dir in UserDirs().Where(Directory.Exists))
            foreach (var file in Directory.EnumerateFiles(dir, "*", options)
                .Where(f => Path.GetExtension(f).ToLowerInvariant() is ".exe" or ".dll" or ".asi" or ".zip" or ".rar" or ".7z" && !IsOwn(f) && Named(Path.GetFileName(f)))
                .Take(3000))
            {
                string mark;
                try { mark = File.ReadAllText(file + ":Zone.Identifier"); }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
                if (mark.Contains("cdn.discordapp.com", StringComparison.OrdinalIgnoreCase) || mark.Contains("media.discordapp.net", StringComparison.OrdinalIgnoreCase))
                    Add("Discord downloads", "info", Path.GetFileName(file), file, File.GetLastWriteTimeUtc(file));
            }
    }

    void Defender()
    {
        foreach (var parts in PowerShell("""
            $p = Get-MpPreference
            @($p.ExclusionPath) + @($p.ExclusionProcess) | Where-Object { $_ } | ForEach-Object { "exclusion|$_" }
            if (-not (Get-MpComputerStatus).RealTimeProtectionEnabled) { "off|Real-time protection is off" }
            """).Select(l => l.Split('|', 2)).Where(p => p.Length == 2))
        {
            Add("Defender", "warn", parts[0] == "off" ? "Protection disabled" : "Antivirus exclusion", parts[1]);
            if (parts[0] == "exclusion") Check("Defender", parts[1], hash: false);
        }
    }

    void BootSecurity()
    {
        using var control = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control");
        var start = control?.GetValue("SystemStartOptions") as string ?? "";
        foreach (var flag in new[] { "TESTSIGNING", "DISABLE_INTEGRITY_CHECKS" })
            if (start.Contains(flag, StringComparison.OrdinalIgnoreCase))
                Add("Boot security", "warn", "Driver signing weakened", flag);
        using var secure = control?.OpenSubKey(@"SecureBoot\State");
        if (secure?.GetValue("UEFISecureBootEnabled") is 0)
            Add("Boot security", "info", "Secure Boot is off", "UEFISecureBootEnabled = 0");
        using var ci = control?.OpenSubKey(@"CI\Config");
        if (ci?.GetValue("VulnerableDriverBlocklistEnable") is 0)
            Add("Boot security", "warn", "Vulnerable driver blocklist is off", "VulnerableDriverBlocklistEnable = 0");
        using var bios = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS");
        var model = $"{bios?.GetValue("SystemManufacturer")} {bios?.GetValue("SystemProductName")}";
        if (new[] { "VirtualBox", "VMware", "Virtual Machine", "QEMU" }.Any(v => model.Contains(v, StringComparison.OrdinalIgnoreCase)))
            Add("Boot security", "warn", "Scan is running in a virtual machine", model);
    }

    void Processes()
    {
        var risky = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                string path;
                try { path = p.MainModule?.FileName ?? p.ProcessName + ".exe"; }
                catch { path = p.ProcessName + ".exe"; }
                Check("Processes", path, hash: Path.IsPathRooted(path));
                if (InUserFolder(path)) risky.Add(path);
            }
        Unsigned("Processes", risky);
    }

    void Modules()
    {
        var found = false;
        // Where FiveM itself is installed. It may have been moved, even to the Desktop.
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FiveM", "FiveM.app") + @"\"
        };
        // FiveM's own files. plugins and mods are where people add things, so they never count.
        bool OwnFile(string file) => roots.Any(r => file.StartsWith(r, StringComparison.OrdinalIgnoreCase)
            && !file[r.Length..].StartsWith(@"plugins\", StringComparison.OrdinalIgnoreCase)
            && !file[r.Length..].StartsWith(@"mods\", StringComparison.OrdinalIgnoreCase));
        var dlls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                if (!p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase)) continue;
                found = true;
                try
                {
                    var exe = p.MainModule?.FileName ?? "";
                    var at = exe.IndexOf(@"\FiveM.app\", StringComparison.OrdinalIgnoreCase);
                    if (at >= 0) roots.Add(exe[..(at + 11)]);
                }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
                try { foreach (ProcessModule m in p.Modules) { Check("FiveM modules", m.FileName); dlls.Add(m.FileName);
                    if (InUserFolder(m.FileName) && !OwnFile(m.FileName)) Add("FiveM modules", "warn", "Module loaded from a user folder: " + m.ModuleName, m.FileName, file: m.FileName); } }
                catch (Exception e) { Add("FiveM modules", "info", $"Could not read {p.ProcessName}", e.Message); }
            }
        if (!found) Add("FiveM modules", "info", "FiveM is not running", "No modules to inspect.");
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + @"\";
        // A changed signed file (HashMismatch) is always a warning.
        Unsigned("FiveM modules", dlls.Where(d => !d.StartsWith(windows, StringComparison.OrdinalIgnoreCase)),
            (file, status) => status != "HashMismatch" && (status == "UnknownError" || OwnFile(file)) ? "info" : "warn");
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
        var files = Directory.GetFiles(dir, "*.pf");
        // A PC in normal use keeps far more records than this.
        if (files.Length < 20)
            Add("Trace cleaning", "warn", "Very few Prefetch records", $"Only {files.Length} files. They may have been deleted, or Windows is newly installed.");
        foreach (var file in files)
        {
            var name = Path.GetFileNameWithoutExtension(file);
            var dash = name.LastIndexOf('-');
            Check("Prefetch", dash > 0 ? name[..dash] : name, File.GetLastWriteTimeUtc(file), false);
            // Windows never does this itself. It stops a record from being updated.
            if (File.GetAttributes(file).HasFlag(FileAttributes.ReadOnly))
                Add("Trace cleaning", "warn", "Prefetch record locked: " + name, "The record is set to read-only.");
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
            if (path.StartsWith(@"\Device\HarddiskVolume", StringComparison.OrdinalIgnoreCase) && path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                Add("BAM", "info", "Ran from a drive that is not connected: " + Path.GetFileName(path), path, FileTime(data, 0));
            Check("BAM", path, FileTime(data, 0));
            Deleted("BAM", path, FileTime(data, 0));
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
                var time = count.GetValue(value) is byte[] d ? FileTime(d, 60) : null;
                Check("UserAssist", path, time);
                Deleted("UserAssist", path, time);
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
                Add("Drivers", "warn", Path.GetFileName(parts[1]), $"Signature {parts[0]}: {parts[1]}", file: parts[1]);
            Check("Drivers", parts[1]);
        }
    }

    void Dns()
    {
        // Only lines that touch the panel or a banned domain are reported.
        var hosts = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
        foreach (var line in File.Exists(hosts) ? File.ReadLines(hosts) : [])
        {
            var names = line.Split('#')[0].Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries).Skip(1);
            foreach (var name in names)
                if (rules.Where(r => r.Type == "domain").Select(r => r.Value).Append("vicheck.xyz").Any(d =>
                    name.Equals(d, StringComparison.OrdinalIgnoreCase) || name.EndsWith("." + d, StringComparison.OrdinalIgnoreCase)))
                    Add("DNS cache", "warn", "Hosts file redirects " + name, "A banned domain or the panel is overridden in the hosts file.");
        }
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
