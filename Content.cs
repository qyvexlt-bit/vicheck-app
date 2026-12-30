using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace VicheckScanner;

// Looks inside files, so that renaming a cheat is not enough to hide it.
// File contents never leave this PC: only what matched, and the file's fingerprint.
partial class Scanner
{
    // The words to look for come from the chosen game (Games.cs).
    static readonly string[] Protectors = [".vmp0", ".vmp1", ".themida", ".winlice", ".enigma1"];

    // Lowercases ASCII in place, so one search covers every spelling.
    static void Lower(byte[] data)
    {
        for (var i = 0; i < data.Length; i++)
            if (data[i] is >= (byte)'A' and <= (byte)'Z') data[i] += 32;
    }

    // Programs store text either one or two bytes per letter.
    static bool Has(byte[] lowered, string word)
    {
        var w = word.ToLowerInvariant();
        return lowered.AsSpan().IndexOf(Encoding.UTF8.GetBytes(w)) >= 0 || lowered.AsSpan().IndexOf(Encoding.Unicode.GetBytes(w)) >= 0;
    }

    // Section names sit in the header. Commercial protectors leave their own.
    static string? Protector(byte[] lowered)
    {
        var head = lowered.AsSpan(0, Math.Min(lowered.Length, 4096)).ToArray();
        return Protectors.FirstOrDefault(p => head.AsSpan().IndexOf(Encoding.ASCII.GetBytes(p)) >= 0);
    }

    record Inspection(List<string> Cheats, bool Game, List<Rule> Strings, string? Protector, List<string> Minecraft);

    Inspection? Inspect(string path)
    {
        byte[] data;
        try
        {
            using var s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (s.Length is < 64 or > 60_000_000 || s.ReadByte() != 'M' || s.ReadByte() != 'Z') return null;
            s.Position = 0;
            data = new byte[s.Length];
            s.ReadExactly(data);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
        Lower(data);
        // With FiveM picked, programs made to cheat in Minecraft count too.
        var mc = VicheckScanner.Game.From("minecraft");
        var other = game.Id == "fivem" && mc.GameWords.Any(w => Has(data, w)) ? mc.CheatWords.Where(w => Has(data, w)).ToList() : [];
        return new(game.CheatWords.Where(w => Has(data, w)).ToList(), game.GameWords.Any(w => Has(data, w)),
            rules.Where(r => r.Type == "string" && r.Value.Length >= 4 && Has(data, r.Value)).ToList(), Protector(data), other);
    }

    // The files among these whose signature Windows accepts.
    static HashSet<string> Signed(IReadOnlyCollection<string> paths)
    {
        var valid = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (paths.Count == 0) return valid;
        var temp = Path.GetTempFileName();
        try
        {
            File.WriteAllLines(temp, paths);
            var script = "Get-Content -LiteralPath '" + temp.Replace("'", "''") + "' -Encoding UTF8 | ForEach-Object { try { if ((Get-AuthenticodeSignature -LiteralPath $_).Status -eq 'Valid') { $_ } } catch {} }";
            valid.UnionWith(PowerShell(script));
        }
        finally { File.Delete(temp); }
        return valid;
    }

    static readonly string[] ProgramTypes = [".exe", ".dll", ".asi", ".sys"];

    IEnumerable<string> Programs()
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var app = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FiveM", "FiveM.app");
        var added = new[] { "plugins", "mods", "citizen" }.Select(d => Path.Combine(app, d)).Where(Directory.Exists)
            .SelectMany(d => Directory.EnumerateFiles(d, "*", options))
            .Where(f => ProgramTypes.Contains(Path.GetExtension(f).ToLowerInvariant()));
        // Running programs from anywhere except Windows and Program Files.
        var skip = new[] { Environment.SpecialFolder.Windows, Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 }
            .Select(f => Environment.GetFolderPath(f)).Where(f => f.Length > 0).ToArray();
        var running = new List<string>();
        foreach (var p in System.Diagnostics.Process.GetProcesses())
            using (p)
            {
                try
                {
                    if (p.MainModule?.FileName is { } path && !skip.Any(s => path.StartsWith(s + @"\", StringComparison.OrdinalIgnoreCase)))
                        running.Add(path);
                }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            }
        return running.Concat(added).Concat(UserFiles(ProgramTypes)).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    void Contents()
    {
        var clock = System.Diagnostics.Stopwatch.StartNew();
        var suspects = new List<(string Path, Inspection Found)>();
        foreach (var path in Programs())
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(120))
            {
                Add("File contents", "info", "Only some files were read", "Stopped after 120 seconds.");
                break;
            }
            if (IsOwn(path) || Inspect(path) is not { } found) continue;
            // Staff rules apply to every program, signed or not.
            foreach (var r in found.Strings)
                Add("File contents", r.Severity, Path.GetFileName(path), $"Contains the string '{r.Value}': {path}", file: path);
            if ((found.Game && found.Cheats.Count >= 3) || found.Protector is not null || found.Minecraft.Count >= 3) suspects.Add((path, found));
        }
        var signed = Signed(suspects.Select(s => s.Path).ToList());
        foreach (var (path, found) in suspects.Where(s => !signed.Contains(s.Path)))
        {
            if (found.Game && found.Cheats.Count >= 3)
                Add("File contents", "warn", "Cheat features inside: " + Path.GetFileName(path),
                    $"Unsigned, mentions {game.Name} and {string.Join(", ", found.Cheats.Take(6))}: {path}", File.GetLastWriteTimeUtc(path), path);
            if (found.Minecraft.Count >= 3)
                Add("File contents", "warn", "Minecraft cheat features inside: " + Path.GetFileName(path),
                    $"Unsigned, mentions Minecraft and {string.Join(", ", found.Minecraft.Take(6))}: {path}", File.GetLastWriteTimeUtc(path), path);
            if (found.Protector is not null)
                Add("File contents", "info", "Protected program: " + Path.GetFileName(path),
                    $"Unsigned and packed against analysis ({found.Protector}): {path}", File.GetLastWriteTimeUtc(path), path);
        }
    }

    // File names inside zip archives, without unpacking them. Only rule and known tool matches are reported.
    void Archives()
    {
        foreach (var zip in UserFiles(".zip").Take(400))
        {
            try
            {
                using var archive = ZipFile.OpenRead(zip);
                foreach (var entry in archive.Entries.Take(2000))
                {
                    if (entry.Name.Length == 0) continue;
                    foreach (var r in rules)
                        if ((r.Type == "filename" && System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(r.Value, entry.Name)) ||
                            (r.Type == "process" && Stem(r.Value).Equals(Stem(entry.Name), StringComparison.OrdinalIgnoreCase)))
                            Add("Archives", r.Severity, "In an archive: " + entry.Name, $"Matched {r.Type} rule '{r.Value}': {zip}", File.GetLastWriteTimeUtc(zip), zip);
                    if (entry.Name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && Tools.TryGetValue(Stem(entry.Name), out var tool))
                        Add("Archives", tool.Severity, "Known tool in an archive: " + entry.Name, $"{tool.Note}: {zip}", File.GetLastWriteTimeUtc(zip), zip);
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or NotSupportedException) { }
        }
    }

    // Windows notes the address a file was downloaded from. Only addresses on banned domains are reported.
    void DownloadSources()
    {
        var domains = rules.Where(r => r.Type == "domain").ToArray();
        if (domains.Length == 0) return;
        foreach (var file in UserFiles(".exe", ".dll", ".asi", ".zip", ".rar", ".7z", ".lua"))
        {
            string mark;
            try { mark = File.ReadAllText(file + ":Zone.Identifier"); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            foreach (var r in SourceMatches(mark, domains))
                Add("Download sources", r.Severity, "Downloaded from " + r.Value, file, File.GetLastWriteTimeUtc(file), file);
        }
    }

    static IEnumerable<Rule> SourceMatches(string mark, Rule[] domains)
    {
        var hosts = mark.Split('\n').Select(l => l.Trim().Split('=', 2))
            .Where(p => p.Length == 2 && p[0] is "HostUrl" or "ReferrerUrl")
            .Select(p => Uri.TryCreate(p[1], UriKind.Absolute, out var u) ? u.Host : "").ToArray();
        return domains.Where(r => hosts.Any(h => h.Equals(r.Value, StringComparison.OrdinalIgnoreCase) || h.EndsWith("." + r.Value, StringComparison.OrdinalIgnoreCase)));
    }

    // Commands used to hide traces. The command lines themselves are never sent.
    static readonly (string What, Regex Pattern)[] CleanupCommands =
    [
        ("Delete the NTFS change journal", new(@"fsutil(\.exe)?\s+usn\s+deletejournal", RegexOptions.IgnoreCase)),
        ("Clear a Windows event log", new(@"wevtutil(\.exe)?\s+(cl|clear-log)\b|\bClear-EventLog\b", RegexOptions.IgnoreCase)),
        ("Delete Prefetch records", new(@"\b(del|erase|rm|Remove-Item)\b.*\\Prefetch\b", RegexOptions.IgnoreCase)),
        ("Add a Defender exclusion", new(@"\bAdd-MpPreference\b.*-Exclusion", RegexOptions.IgnoreCase)),
        ("Turn off Defender protection", new(@"\bSet-MpPreference\b.*-DisableRealtimeMonitoring\s+(\$true|1)", RegexOptions.IgnoreCase)),
        ("Stop a service that records activity", new(@"\b(sc(\.exe)?\s+(stop|delete|config)|net\s+stop|Stop-Service)\b.*\b(SysMain|EventLog|DPS|DiagTrack|bam|PcaSvc)\b", RegexOptions.IgnoreCase)),
        ("Turn on test signing", new(@"bcdedit(\.exe)?.*(testsigning|nointegritychecks)\s+(on|yes)", RegexOptions.IgnoreCase))
    ];

    void CommandHistory()
    {
        var file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            "Microsoft", "Windows", "PowerShell", "PSReadLine", "ConsoleHost_history.txt");
        if (!File.Exists(file)) return;
        // Read one line at a time. No command, count or time is kept or sent.
        var found = new HashSet<string>();
        foreach (var line in File.ReadLines(file).TakeLast(5000))
            foreach (var (what, pattern) in CleanupCommands)
                if (pattern.IsMatch(line)) found.Add(what);
        foreach (var what in found)
            Add("Command history", "warn", what, "A matching command is in the PowerShell history.");
    }

    // Older ways of loading a DLL into every program.
    void Injection()
    {
        foreach (var path in new[] { @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows", @"SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(path);
            if (key?.GetValue("LoadAppInit_DLLs") is 1 && key.GetValue("AppInit_DLLs") is string { Length: > 0 } dlls)
                Add("Autostart", "warn", "A DLL is loaded into every program", "AppInit_DLLs: " + dlls);
        }
    }
}
