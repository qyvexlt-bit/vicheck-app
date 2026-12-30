using Microsoft.Win32;

namespace VicheckScanner;

// FiveM is the main target, so it gets the most ways of looking.
partial class Scanner
{
    static readonly string[] LuaNatives = ["PlayerPedId", "GetPlayerPed", "TriggerServerEvent", "Citizen.InvokeNative", "Citizen.CreateThread", "GetActivePlayers"];

    // A menu script: several cheat features next to FiveM's own script functions.
    List<string> MenuScript(string text) =>
        LuaNatives.Any(n => text.Contains(n, StringComparison.OrdinalIgnoreCase))
            ? game.CheatWords.Where(w => text.Contains(w, StringComparison.OrdinalIgnoreCase)).ToList() : [];

    void Scripts()
    {
        foreach (var file in UserFiles(".lua").Take(3000))
        {
            string text;
            try
            {
                if (new FileInfo(file).Length > 2_000_000) continue;
                text = File.ReadAllText(file);
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { continue; }
            var found = MenuScript(text);
            if (found.Count >= 2)
                Add("FiveM scripts", "warn", "Cheat menu script: " + Path.GetFileName(file),
                    $"Uses FiveM functions and mentions {string.Join(", ", found.Take(6))}: {file}", File.GetLastWriteTimeUtc(file), file);
            foreach (var r in rules.Where(r => r.Type == "string" && r.Value.Length >= 4 && text.Contains(r.Value, StringComparison.OrdinalIgnoreCase)))
                Add("FiveM scripts", r.Severity, Path.GetFileName(file), $"Contains the string '{r.Value}': {file}", File.GetLastWriteTimeUtc(file), file);
        }
    }

    // Names Windows loads by itself from a program's folder, which is how a DLL gets in without an injector.
    static readonly string[] ProxyNames = ["dinput8.dll", "dsound.dll", "version.dll", "winmm.dll", "winhttp.dll", "d3d9.dll", "d3d10.dll", "d3d11.dll", "dxgi.dll", "xinput1_3.dll", "xinput1_4.dll", "opengl32.dll"];

    void ProxyDlls()
    {
        var found = FiveMRoots()
            .SelectMany(app => new[] { app, Path.GetDirectoryName(app)!, Path.Combine(app, "plugins") })
            .SelectMany(dir => ProxyNames.Select(n => Path.Combine(dir, n))).Where(File.Exists).ToList();
        var signed = Signed(found);
        foreach (var file in found.Where(f => !signed.Contains(f)))
            Add("FiveM loaders", "warn", "DLL that loads itself with FiveM: " + Path.GetFileName(file),
                "Unsigned. Graphics tools such as ReShade use these names too: " + file, File.GetLastWriteTimeUtc(file), file);

        // A "debugger" set for FiveM starts another program in its place.
        foreach (var name in new[] { "FiveM.exe", "GTA5.exe" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" + name);
            if (key?.GetValue("Debugger") is string debugger)
                Add("Autostart", "warn", "Another program runs in place of " + name, debugger);
        }
    }

    // What private, runnable FiveM memory says. Words only count inside a hidden module,
    // because server scripts and admin menus legitimately mention the same things.
    (List<string> Cheats, List<Rule> Strings) MemoryText(byte[] data, bool hidden)
    {
        Lower(data);
        return (hidden ? game.CheatWords.Where(w => Has(data, w)).ToList() : [],
            rules.Where(r => r.Type == "string" && r.Value.Length >= 4 && Has(data, r.Value)).ToList());
    }
}
