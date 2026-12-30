using System.IO.Compression;
using System.Text;
using System.Xml.Linq;

namespace VicheckScanner;

// The citizen and mods folders: changed game data is how "no recoil" and aim cheats hide without any program.
partial class Scanner
{
    static readonly string[] WeaponData = ["weapon", "pedaccuracy", "pedbounds", "pedhealth", "pickups"];

    static bool IsWeaponData(string name) =>
        Path.GetExtension(name).ToLowerInvariant() is ".meta" or ".ymt" or ".xml" &&
        WeaponData.Any(w => name.StartsWith(w, StringComparison.OrdinalIgnoreCase));

    static readonly string[] Guns = ["PISTOL", "RIFLE", "SMG", "MG", "SHOTGUN", "REVOLVER"];

    // Guns that were given neither spread nor recoil. Melee weapons have neither by design, so only guns count.
    static List<string> NoRecoil(Stream meta)
    {
        static bool Zero(XElement item, string field) =>
            double.TryParse((string?)item.Element(field)?.Attribute("value"), System.Globalization.CultureInfo.InvariantCulture, out var v) && v == 0;
        try
        {
            return XDocument.Load(meta).Descendants("Item")
                .Where(i => (string?)i.Attribute("type") == "CWeaponInfo")
                .Where(i => Zero(i, "AccuracySpread") && Zero(i, "RecoilShakeAmplitude"))
                .Select(i => (string?)i.Element("Name") ?? "")
                .Where(n => n.StartsWith("WEAPON_") && Guns.Any(g => n.Contains(g)))
                .ToList();
        }
        catch (System.Xml.XmlException) { return []; }
    }

    record RpfEntry(string Name, long Offset, int Stored, int Size);

    // The file list of a game archive (RPF7). Returns null when it is encrypted or not an archive.
    static List<RpfEntry>? ReadRpf(Stream s, long start)
    {
        if (start + 16 > s.Length) return null;
        s.Position = start;
        var r = new BinaryReader(s, Encoding.UTF8, leaveOpen: true);
        if (r.ReadUInt32() != 0x52504637) return null;
        var count = r.ReadInt32();
        var namesLength = r.ReadInt32();
        var encryption = r.ReadUInt32();
        if (encryption is not (0 or 0x4E45504F) || count is < 1 or > 100_000 || namesLength is < 1 or > 4_000_000 ||
            start + 16 + count * 16L + namesLength > s.Length) return null;
        var table = r.ReadBytes(count * 16);
        var names = r.ReadBytes(namesLength);
        var entries = new List<RpfEntry>();
        for (var i = 0; i < count; i++)
        {
            var packed = BitConverter.ToUInt64(table, i * 16);
            var offset = (long)(packed >> 40);
            if (offset == 0x7FFFFF) continue; // a folder
            var at = (int)(packed & 0xFFFF);
            var end = at < names.Length ? Array.IndexOf(names, (byte)0, at) : -1;
            if (end < 0) continue;
            entries.Add(new(Encoding.UTF8.GetString(names, at, end - at), start + (offset & 0x7FFFFF) * 512,
                (int)((packed >> 16) & 0xFFFFFF), BitConverter.ToInt32(table, i * 16 + 8)));
        }
        return entries;
    }

    static Stream? Unpack(Stream s, RpfEntry e)
    {
        var length = e.Stored == 0 ? e.Size : e.Stored;
        if (length is <= 0 or > 4_000_000 || e.Offset + length > s.Length) return null;
        s.Position = e.Offset;
        var data = new byte[length];
        s.ReadExactly(data);
        if (e.Stored == 0) return new MemoryStream(data);
        try
        {
            var output = new MemoryStream();
            using var deflate = new DeflateStream(new MemoryStream(data), CompressionMode.Decompress);
            var buffer = new byte[81920];
            int got;
            while ((got = deflate.Read(buffer)) > 0)
            {
                output.Write(buffer, 0, got);
                if (output.Length > 8_000_000) return null;
            }
            output.Position = 0;
            return output;
        }
        catch (InvalidDataException) { return null; }
    }

    // Looks through an archive and the archives inside it.
    void Archive(string path, Stream s, long start, int depth, bool inMods)
    {
        if (ReadRpf(s, start) is not { } entries)
        {
            if (depth == 0) Add("FiveM data", "info", "Could not look inside: " + Path.GetFileName(path), path);
            return;
        }
        var time = File.GetLastWriteTimeUtc(path);
        foreach (var e in entries)
        {
            foreach (var r in rules)
                if (r.Type == "filename" && System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(r.Value, e.Name))
                    Add("FiveM data", r.Severity, "In a game archive: " + e.Name, $"Matched filename rule '{r.Value}': {path}", time, path);
            if (e.Name.EndsWith(".rpf", StringComparison.OrdinalIgnoreCase) && e.Stored == 0 && depth < 3 && e.Offset > start)
                Archive(path, s, e.Offset, depth + 1, inMods);
            if (!IsWeaponData(e.Name)) continue;
            if (inMods) Add("FiveM data", "warn", "Weapon data in mods: " + e.Name, "Changes how weapons behave: " + path, time, path);
            if (Unpack(s, e) is { } meta && NoRecoil(meta) is { Count: > 0 } guns)
                Add("FiveM data", "warn", "No spread and no recoil: " + e.Name, $"{string.Join(", ", guns.Take(5))} in {path}", time, path);
        }
    }

    void GameData(IEnumerable<string> roots)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint };
        var clock = System.Diagnostics.Stopwatch.StartNew();
        foreach (var app in roots)
            foreach (var folder in new[] { "mods", "citizen" })
            {
                var dir = Path.Combine(app, folder);
                if (!Directory.Exists(dir)) continue;
                var inMods = folder == "mods";
                foreach (var file in Directory.EnumerateFiles(dir, "*", options))
                {
                    if (clock.Elapsed > TimeSpan.FromSeconds(120)) { Add("FiveM data", "info", "Only some game files were read", "Stopped after 120 seconds."); return; }
                    try
                    {
                        var name = Path.GetFileName(file);
                        var ext = Path.GetExtension(file).ToLowerInvariant();
                        // Staff rules apply here too. mods is already checked by the folder module.
                        if (!inMods) Check("FiveM data", file, File.GetLastWriteTimeUtc(file));
                        if (ext == ".asi" || (ext == ".exe" && !inMods))
                            Add("FiveM data", "warn", $"Program added to {folder}: {name}", file, File.GetLastWriteTimeUtc(file), file);
                        if (ext == ".rpf")
                        {
                            using var s = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            Archive(file, s, 0, 0, inMods);
                        }
                        else if (IsWeaponData(name))
                        {
                            Add("FiveM data", inMods ? "warn" : "info", $"Weapon data in {folder}: {name}", file, File.GetLastWriteTimeUtc(file), file);
                            if (new FileInfo(file).Length > 4_000_000) continue;
                            using var meta = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            if (NoRecoil(meta) is { Count: > 0 } guns)
                                Add("FiveM data", "warn", "No spread and no recoil: " + name, $"{string.Join(", ", guns.Take(5))} in {file}", File.GetLastWriteTimeUtc(file), file);
                        }
                    }
                    catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
                }
            }
    }

    // FiveM may have been moved, so the running game is asked too.
    static IEnumerable<string> FiveMRoots()
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            { Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "FiveM", "FiveM.app") };
        foreach (var p in System.Diagnostics.Process.GetProcesses())
            using (p)
            {
                if (!p.ProcessName.StartsWith("FiveM", StringComparison.OrdinalIgnoreCase)) continue;
                try
                {
                    var exe = p.MainModule?.FileName ?? "";
                    var at = exe.IndexOf(@"\FiveM.app\", StringComparison.OrdinalIgnoreCase);
                    if (at >= 0) roots.Add(exe[..(at + 10)]);
                }
                catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { }
            }
        return roots;
    }
}
