using System.IO.Compression;

namespace VicheckScanner;

// What each game's cheats look like. Staff pick the game when they make the key.
record Game(string Id, string Name, string[] CheatWords, string[] GameWords)
{
    static readonly Game[] All =
    [
        new("fivem", "FiveM",
            ["aimbot", "triggerbot", "silent aim", "silentaim", "no recoil", "norecoil", "magic bullet", "magicbullet", "wallhack", "skeleton esp", "player esp", "vehicle esp", "godmode", "noclip"],
            ["fivem", "gtaprocess", "citizenfx", "gta5.exe"]),
        new("minecraft", "Minecraft",
            ["killaura", "autoclicker", "aimassist", "scaffold", "autototem", "crystalaura", "nofall", "xray"],
            ["minecraft", "javaw.exe"]),
        new("roblox", "Roblox",
            ["aimbot", "silent aim", "triggerbot", "getgenv", "getrawmetatable", "hookmetamethod", "autoexec", "noclip", "player esp"],
            ["roblox"]),
        new("rust", "Rust",
            ["aimbot", "no recoil", "norecoil", "silent aim", "triggerbot", "player esp", "skeleton esp", "magic bullet"],
            ["rustclient"])
    ];

    public static Game From(string? id) => All.FirstOrDefault(g => g.Id == id) ?? All[0];
}

partial class Scanner
{
    static readonly string[] ClientPackages = ["net/wurstclient/", "meteordevelopment/meteorclient/", "net/ccbluex/liquidbounce/"];

    // A jar is a zip. Cheat clients name their classes after the features.
    static (string? Client, List<string> Features) ReadJar(string path, string[] words)
    {
        using var jar = ZipFile.OpenRead(path);
        string? client = null;
        var features = new HashSet<string>();
        foreach (var entry in jar.Entries.Take(30_000))
        {
            var name = entry.FullName.ToLowerInvariant();
            client ??= ClientPackages.FirstOrDefault(name.StartsWith);
            if (!name.EndsWith(".class")) continue;
            var file = entry.Name.ToLowerInvariant();
            foreach (var w in words) if (file.Contains(w)) features.Add(w);
        }
        return (client, features.ToList());
    }

    void Minecraft()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), ".minecraft");
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var jars = new[] { "mods", "versions" }.Select(d => Path.Combine(root, d)).Where(Directory.Exists)
            .SelectMany(d => Directory.EnumerateFiles(d, "*.jar", options)).Concat(UserFiles(".jar")).Distinct().Take(1500);
        var clock = System.Diagnostics.Stopwatch.StartNew();
        foreach (var jar in jars)
        {
            if (clock.Elapsed > TimeSpan.FromSeconds(90)) { Add("Minecraft", "info", "Only some jar files were read", "Stopped after 90 seconds."); break; }
            Check("Minecraft", jar, File.GetLastWriteTimeUtc(jar));
            try
            {
                var (client, features) = ReadJar(jar, Game.From("minecraft").CheatWords);
                if (client is not null)
                    Add("Minecraft", "warn", "Cheat client: " + Path.GetFileName(jar), $"Contains {client}: {jar}", File.GetLastWriteTimeUtc(jar), jar);
                else if (features.Count > 0)
                    Add("Minecraft", features.Count >= 2 ? "warn" : "info", "Cheat features in a jar: " + Path.GetFileName(jar),
                        $"Classes named {string.Join(", ", features.Take(6))}: {jar}", File.GetLastWriteTimeUtc(jar), jar);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException) { }
        }

        var packs = Path.Combine(root, "resourcepacks");
        if (Directory.Exists(packs))
            foreach (var pack in Directory.EnumerateFileSystemEntries(packs))
                if (Path.GetFileName(pack).Contains("xray", StringComparison.OrdinalIgnoreCase))
                    Add("Minecraft", "warn", "X-ray resource pack: " + Path.GetFileName(pack), pack, File.GetLastWriteTimeUtc(pack), pack);

        // Some launchers use agents too, so staff must look at what it is.
        foreach (var agent in PowerShell("""
            Get-CimInstance Win32_Process -Filter "Name='javaw.exe' OR Name='java.exe'" | ForEach-Object {
              [regex]::Matches([string]$_.CommandLine, '-javaagent:("[^"]+"|\S+)') | ForEach-Object { $_.Groups[1].Value.Trim('"') }
            }
            """).Distinct())
            Add("Minecraft", "warn", "Java agent attached to a running game", agent);
    }

    static readonly string[] Executors = ["JJSploit", "Krnl", "Fluxus", "Solara", "Synapse X"];

    void Roblox()
    {
        foreach (var root in new[] { Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData })
            foreach (var name in Executors)
            {
                var dir = Path.Combine(Environment.GetFolderPath(root), name);
                if (Directory.Exists(dir)) Add("Roblox", "warn", "Executor folder: " + name, dir, Directory.GetLastWriteTimeUtc(dir));
            }
    }

    static bool IsRecoilScript(string name, string text) =>
        (name.Contains("recoil", StringComparison.OrdinalIgnoreCase) || text.Contains("recoil", StringComparison.OrdinalIgnoreCase)) &&
        new[] { "MoveMouseRelative", "mouse_event", "MouseMove", "MouseDelta", "<KeyDown" }.Any(w => text.Contains(w, StringComparison.OrdinalIgnoreCase));

    // Mouse macros that pull the aim down: cheating without touching the game.
    void RecoilScripts()
    {
        foreach (var file in UserFiles(".ahk", ".lua", ".amc", ".mgn"))
        {
            try
            {
                if (new FileInfo(file).Length > 1_000_000 || !IsRecoilScript(Path.GetFileName(file), File.ReadAllText(file))) continue;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            Add(game.Id == "rust" ? "Rust" : "Recoil scripts", "warn", "Recoil script: " + Path.GetFileName(file), file, File.GetLastWriteTimeUtc(file), file);
        }
    }
}
