using System.Runtime.InteropServices;

namespace VicheckScanner;

static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
    }
}

class MainForm : Form
{
    // The same colours as the website.
    static readonly Color Back = ColorTranslator.FromHtml("#020409");
    static readonly Color Surface = ColorTranslator.FromHtml("#080D18");
    static readonly Color Line = ColorTranslator.FromHtml("#182440");
    static readonly Color Ink = ColorTranslator.FromHtml("#EDF2FF");
    static readonly Color Muted = ColorTranslator.FromHtml("#8D9ABD");
    static readonly Color Accent = ColorTranslator.FromHtml("#2F7BFF");

    const string Disclosure = """
        This scan runs only with your consent. It reads:
        • Running processes and their program files (name, hash)
        • Modules loaded in FiveM and their signatures
        • FiveM memory, read only, to find injected code (only its address and size are sent)
        • Files in the FiveM plugins and mods folders (all names, sizes, dates)
        • Game data in the FiveM citizen and mods folders, including inside .rpf archives (only findings are sent)
        • Prefetch, BAM, UserAssist, MuiCache and compatibility records of programs run
        • ShimCache and the Windows program launch log
        • The NTFS change journal for deleted and renamed files (only rule matches)
        • In Downloads, Desktop and Temp only programs, scripts and archives are opened. Pictures and documents are not
        • Installed driver services, and the PC maker and model (to spot virtual machines)
        • Recycle Bin, Downloads, Desktop and Temp (only rule matches)
        • Deleted programs from those folders, only if a cheat rule names them
        • Files there that came from Discord, only if a cheat rule names them
        • Defender exclusions and status, boot security settings
        • Running drivers and their signatures
        • DNS cache and hosts file (only matches to banned domains or this panel are reported)
        • Signs of trace cleaning: Prefetch, event log clearing, key services
        • The inside of running, FiveM plugin and user folder programs, to find cheat code (contents are not sent)
        • File names inside zip archives in your folders (only rule matches)
        • Where downloaded files came from (only banned domains are reported)
        • PowerShell command history, only for a fixed list of trace cleaning commands (only the name of the sign is sent)
        • A SHA-256 fingerprint of each flagged file is sent, so staff can look it up

        • FiveM: menu scripts (.lua) in your folders, DLLs that load with the game,
          text in private runnable FiveM memory (only matches are sent)

        Staff choose the game. A FiveM check also runs the Minecraft and macro items below:
        • Minecraft: jar files in your folders and .minecraft, resource pack names, Java agents
        • Roblox: folders left by known script executors
        • Rust: mouse macro scripts in your folders
        • Where FiveM threads start, to find injected code
        • Overlay windows and windows hidden from screen capture (program path only)
        • Programs that start with Windows (only rule matches and unsigned ones)
        • Recent files list and crash reports (only rule matches)
        • Defender history of cheats and hack tools
        • PCI and USB device IDs (vendor and product code of DMA cards and programmable boards only)

        Also sent: Windows version, architecture, last boot time.
        Not collected: passwords, cookies, browser history, messages, document contents or screenshots.

        Results are uploaded to the server that issued your code. Nothing is installed and no service is created. Close this window to decline.
        """;

    [DllImport("dwmapi.dll")]
    static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        var dark = 1;
        _ = DwmSetWindowAttribute(Handle, 20, ref dark, sizeof(int));
    }

    public MainForm()
    {
        Text = "Vicheck Scanner";
        AutoScaleMode = AutoScaleMode.None;
        ClientSize = new Size(860 * DeviceDpi / 96, 640 * DeviceDpi / 96);
        FormBorderStyle = FormBorderStyle.None;
        DoubleBuffered = true;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Back;
        Round(this, 12 * DeviceDpi / 96);
        spin.Tick += (_, _) => { turn += 0.028f; rail?.Invalidate(); };
        if (SystemInformation.IsMenuAnimationEnabled) spin.Start(); else turn = -0.6f;
        FormClosed += (_, _) => spin.Dispose();
        ForeColor = Ink;
        Font = new Font("Segoe UI", 10);
        ShowConsent();
    }

    const int Side = 260;
    int stage;

    // One clock turns the logo for as long as the window is open.
    readonly System.Windows.Forms.Timer spin = new() { Interval = 33 };
    Canvas? rail;
    float turn;

    Canvas Sidebar()
    {
        var side = new Canvas { Size = new Size(Side, 640), BackColor = Surface };
        side.Draw = g =>
        {
            using var accent = new SolidBrush(Accent);
            using var ink = new SolidBrush(Ink);
            using var muted = new SolidBrush(Muted);
            using var line = new Pen(Line);
            using var dot = new SolidBrush(Color.FromArgb(34, Accent));
            using var brand = new Font("Bahnschrift", 19, FontStyle.Bold);
            using var small = new Font("Consolas", 9);
            using var item = new Font("Segoe UI", 11);
            using var current = new Font("Segoe UI Semibold", 11);
            // The same pixel field as the website, thinning out downwards.
            for (var x = 0; x < 20; x++)
                for (var y = 0; y < 15; y++)
                    if ((x * 37 + y * 91) % 11 < 5 - Math.Sqrt((x - 10) * (x - 10) + (y - 6) * (y - 6)) / 2.2)
                        g.FillRectangle(dot, x * 13 + 2, y * 13 + 14, 10, 10);
            DrawSolid(g, 62, 34, 136, MathF.Sin(turn) * 0.66f);
            using var middle = new StringFormat { Alignment = StringAlignment.Center };
            g.DrawString("Vicheck", brand, ink, Side / 2f, 180, middle);
            g.DrawLine(line, 24, 232, Side - 24, 232);
            string[] steps = ["Agreement", "Access code", "Scan", "Results"];
            for (var i = 0; i < steps.Length; i++)
            {
                var y = 254 + i * 46;
                using var box = Pill(new RectangleF(24, y, 28, 28), 8);
                if (i <= stage) g.FillPath(accent, box); else g.DrawPath(line, box);
                Center(g, i < stage ? "✓" : (i + 1).ToString(), 10, i <= stage ? Color.FromArgb(2, 8, 23) : Muted, 38, y + 14);
                g.DrawString(steps[i], i == stage ? current : item, i == stage ? ink : muted, 64, y + 4);
            }
            g.DrawLine(line, Side - 1, 0, Side - 1, 640);
            g.DrawString("v" + Application.ProductVersion.Split('+')[0], small, muted, 24, 604);
        };
        return rail = side;
    }

    // The mark on a 100 x 100 grid: scattered pieces coming back together as a solid stroke.
    static readonly PointF[][] Solid = [[new(36, 82), new(66, 16), new(90, 16), new(56, 82)], [new(34, 66), new(48, 66), new(48, 80), new(34, 80)], [new(26, 49), new(40, 49), new(40, 63), new(26, 63)]];
    static readonly PointF[][] Bits = [[new(18, 32), new(31, 32), new(31, 45), new(18, 45)], [new(8, 18), new(18, 18), new(18, 28), new(8, 28)], [new(28, 15), new(35, 15), new(35, 22), new(28, 22)]];

    // Turned around its upright axis: narrower, with its side showing behind it.
    static void DrawSolid(Graphics g, float x, float y, float size, float angle)
    {
        var k = size / 100f;
        var (wide, depth) = (MathF.Cos(angle), MathF.Sin(angle) * size * 0.16f);
        PointF[] At(PointF[] shape, float back) => shape.Select(p => new PointF(x + size / 2 + (p.X - 49) * k * wide + back, y + (p.Y + 1.5f) * k)).ToArray();
        for (var i = 14; i >= 1; i--)
        {
            using var side = new SolidBrush(Color.FromArgb(14, 40 + (14 - i) * 3, 96 + (14 - i) * 5));
            foreach (var shape in Solid.Concat(Bits)) g.FillPolygon(side, At(shape, depth * i / 14f));
        }
        using var solid = new SolidBrush(Color.FromArgb(47, 123, 255));
        using var bits = new SolidBrush(Color.FromArgb(156, 195, 255));
        foreach (var shape in Solid) g.FillPolygon(solid, At(shape, 0));
        foreach (var shape in Bits) g.FillPolygon(bits, At(shape, 0));
    }

    static System.Drawing.Drawing2D.GraphicsPath Pill(RectangleF r, float d)
    {
        var path = new System.Drawing.Drawing2D.GraphicsPath();
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    static void Round(Control c, int diameter)
    {
        var size = c is Form f ? f.ClientSize : c.Size;
        using var path = Pill(new RectangleF(0, 0, size.Width, size.Height), diameter);
        c.Region = new Region(path);
    }

    [DllImport("user32.dll")]
    static extern bool ReleaseCapture();

    [DllImport("user32.dll")]
    static extern IntPtr SendMessage(IntPtr hwnd, int message, int wparam, int lparam);

    void Drag(Control c) => c.MouseDown += (_, e) =>
    {
        if (e.Button != MouseButtons.Left) return;
        ReleaseCapture();
        _ = SendMessage(Handle, 0xA1, 2, 0);
    };

    // Minimize and close, since the window has no system title bar.
    Canvas WindowButtons()
    {
        var buttons = new Canvas { Location = new Point(780, 8), Size = new Size(72, 32), Cursor = Cursors.Hand, BackColor = Back };
        buttons.Draw = g =>
        {
            using var pen = new Pen(Muted, 1.5f);
            g.DrawLine(pen, 12, 16, 24, 16);
            g.DrawLine(pen, 48, 10, 60, 22);
            g.DrawLine(pen, 60, 10, 48, 22);
        };
        buttons.MouseClick += (_, e) =>
        {
            if (e.X < buttons.Width / 2) WindowState = FormWindowState.Minimized;
            else Close();
        };
        return buttons;
    }

    void Page(string title, params Control[] body)
    {
        Controls.Clear();
        var heading = new Label { Text = title, ForeColor = Ink, Font = new Font("Bahnschrift", 20, FontStyle.Bold), AutoSize = true, Location = new Point(Side + 28, 20) };
        foreach (var c in body) c.Left += Side;
        var side = Sidebar();
        Drag(side);
        Drag(heading);
        Controls.Add(WindowButtons());
        Controls.Add(side);
        Controls.Add(heading);
        Controls.AddRange(body);
        Controls[0].BringToFront();
        foreach (var c in Controls.Cast<Control>().ToArray())
        {
            c.Scale(new SizeF(DeviceDpi / 96f, DeviceDpi / 96f));
            if (c is Button or Panel) Round(c, 12 * DeviceDpi / 96);
        }
    }

    static Label Info(string text, int y, int height) =>
        new() { Text = text, Location = new Point(30, y), Size = new Size(540, height) };

    static Button Primary(string text) => new()
    {
        Text = text, Location = new Point(30, 550), Size = new Size(540, 48), FlatStyle = FlatStyle.Flat, FlatAppearance = { BorderSize = 0 },
        BackColor = Accent, ForeColor = Color.FromArgb(2, 8, 23), Font = new Font("Segoe UI Semibold", 11), Cursor = Cursors.Hand
    };

    const string Intro = """
        Before continuing
        Read this agreement to the end. By pressing "I Agree" you accept it. If you do not agree, press "Decline & Exit" and nothing is scanned or sent. If you are under 18, ask a parent or guardian first.

        What the scan does
        """;

    // Filled in at build time: see Controller and Contact in the project file.
    static string About(string key) => System.Reflection.CustomAttributeExtensions
        .GetCustomAttributes<System.Reflection.AssemblyMetadataAttribute>(typeof(MainForm).Assembly)
        .FirstOrDefault(a => a.Key == key)?.Value ?? "not set";

    static string Outro => $"""

        Who sees the results
        The licensed staff member who created your code and the panel admins. A short summary (check name, verdict, counts) may be posted to the staff Discord channel.

        Data controller and legal basis
        Controller: {About("Controller")}
        Contact: {About("Contact")}
        Your data is processed to check for cheats, on the basis of your consent (GDPR Article 6(1)(a)). The hosting and database providers of the panel store it for the controller.

        Deletion and your rights
        Results are deleted automatically 30 days after the check was created. Before that you can ask the contact above for a copy, a correction or deletion, or withdraw your consent. Withdrawing does not undo checks already made. You can also complain to your data protection authority (in Lithuania: vdai.lrv.lt).

        Results and decisions
        The scanner never bans anyone. Findings can be false positives and staff must review them.

        Your choice
        Running the scan is voluntary. Server rules may still apply if you decline.

        Website and privacy notice: vicheck.xyz
        """;

    static Button Secondary(string text) => new()
    {
        Text = text, Location = new Point(30, 550), Size = new Size(260, 48), FlatStyle = FlatStyle.Flat, FlatAppearance = { BorderSize = 0 },
        BackColor = Color.FromArgb(17, 28, 56), ForeColor = Ink, Font = new Font("Segoe UI Semibold", 11), Cursor = Cursors.Hand
    };

    void ShowConsent()
    {
        stage = 0;
        var box = new SmoothPanel { Location = new Point(30, 100), Size = new Size(540, 435), AutoScroll = true, BackColor = Surface };
        var y = 16;
        foreach (var line in (Intro + "\n" + Disclosure + Outro).Split('\n').Select(l => l.TrimEnd('\r')))
        {
            var title = line is "Before continuing" or "What the scan does" or "Who sees the results" or "Data controller and legal basis" or "Deletion and your rights" or "Results and decisions" or "Your choice";
            var font = title ? new Font("Segoe UI Semibold", 11) : Font;
            var height = TextRenderer.MeasureText(line.Length == 0 ? " " : line, font, new Size(490 * DeviceDpi / 96, int.MaxValue), TextFormatFlags.WordBreak).Height * 96 / DeviceDpi;
            box.Controls.Add(new Label { UseMnemonic = false, Text = line, Font = font, Location = new Point(16, y), Size = new Size(500, height + 4), ForeColor = title ? Accent : Ink });
            y += height + (title ? 12 : 4);
        }
        var read = new Label { Text = "0% read", Location = new Point(440, 66), Size = new Size(130, 24), ForeColor = Muted, TextAlign = ContentAlignment.MiddleRight };
        read.Size = new Size(96, 28);
        read.Left = 474;
        var decline = Secondary("Decline && Exit");
        var agree = Primary("I Agree");
        agree.Location = new Point(310, 550);
        agree.Size = new Size(260, 48);
        agree.Enabled = false;

        var best = 0;
        var timer = new System.Windows.Forms.Timer { Interval = 100 };
        timer.Tick += (_, _) =>
        {
            var max = box.DisplayRectangle.Height - box.ClientSize.Height;
            var now = max <= 0 ? 100 : Math.Min(100, -box.AutoScrollPosition.Y * 100 / max);
            best = Math.Max(best, now >= 98 ? 100 : now);
            read.Text = best + "% read";
            agree.Enabled = best == 100;
        };
        agree.Click += (_, _) => { timer.Dispose(); ShowCode(); };
        decline.Click += (_, _) => Close();
        Page("Agreement", Info("Scroll to the bottom to continue.", 68, 24), read, box, decline, agree);
        read.BringToFront();
        _ = SetWindowTheme(box.Handle, "DarkMode_Explorer", null);
        box.Focus();
        timer.Start();
    }

    void ShowCode()
    {
        stage = 1;
        var code = new TextBox { MaxLength = 6, Location = new Point(-600, 0), Width = 100 };
        var boxes = new Canvas { Location = new Point(0, 210), Size = new Size(600, 100), Cursor = Cursors.IBeam };
        var caret = new System.Windows.Forms.Timer { Interval = 500 };
        var blink = true;
        boxes.Draw = g =>
        {
            for (var i = 0; i < 6; i++)
            {
                var x = 90 + i * 68 + (i > 2 ? 14 : 0);
                var active = i == code.TextLength && code.Enabled;
                using var back = new SolidBrush(Surface);
                using var border = new Pen(active ? Accent : Line, active ? 2 : 1);
                using var tile = Pill(new RectangleF(x, 10, 56, 72), 12);
                g.FillPath(back, tile);
                g.DrawPath(border, tile);
                if (i < code.TextLength) Center(g, code.Text[i].ToString(), 28, Ink, x + 28, 46);
                else if (active && blink) Center(g, "|", 24, Accent, x + 28, 44);
            }
        };
        var status = Info("", 340, 80);
        status.TextAlign = ContentAlignment.TopCenter;
        var start = Primary("Start scan");
        start.Enabled = false;
        code.TextChanged += (_, _) =>
        {
            var digits = new string(code.Text.Where(char.IsAsciiDigit).ToArray());
            if (digits != code.Text) { code.Text = digits; code.SelectionStart = digits.Length; return; }
            start.Enabled = digits.Length == 6;
            boxes.Invalidate();
        };
        boxes.Click += (_, _) => { code.Focus(); code.SelectionStart = code.TextLength; };
        caret.Tick += (_, _) => { blink = !blink; boxes.Invalidate(); };
        start.Click += async (_, _) =>
        {
            start.Enabled = code.Enabled = false;
            status.Text = "Checking code…";
            try
            {
                var session = await Api.Start(code.Text);
                caret.Dispose();
                AcceptButton = null;
                await Scan(session);
            }
            catch (Exception e)
            {
                status.Text = "Could not start: " + e.Message;
                start.Enabled = code.Enabled = true;
                code.Focus();
            }
        };
        Page("Enter your code", Info("Type or paste the 6-digit code from staff.", 100, 30), code, boxes, status, start);
        AcceptButton = start;
        code.Focus();
        caret.Start();
    }

    Canvas NewCanvas()
    {
        var canvas = new Canvas { Size = new Size(600, 640) };
        Page("", canvas);
        return canvas;
    }

    static void Center(Graphics g, string text, float size, Color color, float x, float y)
    {
        using var font = new Font("Segoe UI Semibold", size);
        using var brush = new SolidBrush(color);
        using var format = new StringFormat { Alignment = StringAlignment.Center, LineAlignment = StringAlignment.Center };
        g.DrawString(text, font, brush, x, y, format);
    }

    async Task Scan(StartResponse session)
    {
        stage = 2;
        var canvas = NewCanvas();
        var (target, step, shown) = (0, "Starting…", 0f);
        var done = new List<string>();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        canvas.Draw = g =>
        {
            using var ink = new SolidBrush(Ink);
            using var muted = new SolidBrush(Muted);
            using var accent = new SolidBrush(Accent);
            using var line = new SolidBrush(Line);
            using var panel = new SolidBrush(Surface);
            using var border = new Pen(Line);
            using var title = new Font("Bahnschrift", 20, FontStyle.Bold);
            using var big = new Font("Bahnschrift", 46, FontStyle.Bold);
            using var text = new Font("Segoe UI", 10.5f);
            using var mono = new Font("Consolas", 10);
            g.DrawString(Game.From(session.Game).Name + " scan", title, ink, 26, 20);
            g.DrawString($"{(int)MathF.Round(shown)}%", big, ink, 22, 72);
            g.DrawString(step, text, accent, 30, 156);
            using var right = new StringFormat { Alignment = StringAlignment.Far };
            g.DrawString($"elapsed {clock.Elapsed:mm\\:ss}", mono, muted, 570, 110, right);
            g.DrawString($"{done.Count} parts finished", mono, muted, 570, 130, right);
            // One block for every twentieth of the scan.
            for (var i = 0; i < 20; i++)
                g.FillRectangle(shown >= (i + 1) * 5 ? accent : line, 30 + i * 27, 190, 23, 8);
            using var table = Pill(new RectangleF(30, 222, 540, 390), 12);
            g.FillPath(panel, table);
            g.DrawPath(border, table);
            g.DrawString("Module", mono, muted, 46, 236);
            g.DrawString("Status", mono, muted, 554, 236, right);
            g.FillRectangle(line, 30, 260, 540, 1);
            // The running part first, then the latest finished ones.
            var rows = done.TakeLast(9).Reverse().Select(n => (n, "done")).Prepend((step, shown >= 99.5f ? "done" : "running")).ToArray();
            for (var i = 0; i < rows.Length; i++)
            {
                var y = 270 + i * 33;
                g.DrawString(rows[i].Item1, text, i == 0 ? ink : muted, 46, y);
                g.DrawString(rows[i].Item2, mono, i == 0 ? accent : muted, 554, y + 2, right);
                if (i < rows.Length - 1) g.FillRectangle(line, 46, y + 27, 508, 1);
            }
        };
        var progress = new Progress<(int Percent, string Step)>(p => {
            if (step != "Starting…") done.Add(step);
            (target, step) = (p.Percent, p.Step);
        });
        var task = Task.Run(() => new Scanner(session.Rules, session.Game).Run(progress));
        while (!task.IsCompleted || shown < 99.5f)
        {
            if (task.IsCompleted) target = 100;
            shown += (target - shown) * 0.12f;
            canvas.Invalidate();
            await Task.Delay(16);
        }
        await Upload(session.Token, await task);
    }

    async Task Upload(string token, List<Finding> findings)
    {
        stage = 3;
        var status = Info("Uploading results…", 200, 150);
        Page("Uploading", status);
        var system = new
        {
            os = RuntimeInformation.OSDescription,
            architecture = RuntimeInformation.OSArchitecture.ToString(),
            bootTime = DateTimeOffset.Now - TimeSpan.FromMilliseconds(Environment.TickCount64),
            scannerVersion = Application.ProductVersion
        };
        try
        {
            await Api.Result(token, system, findings);
            status.Text = "Results sent. This window will close.";
            await Task.Delay(2500);
            Close();
        }
        catch (Exception e)
        {
            status.Text = "Upload failed: " + e.Message;
            var retry = Primary("Retry upload");
            retry.Left += Side;
            retry.Scale(new SizeF(DeviceDpi / 96f, DeviceDpi / 96f));
            Round(retry, retry.Height);
            retry.Click += async (_, _) => await Upload(token, findings);
            Controls.Add(retry);
        }
    }

    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    static extern int SetWindowTheme(IntPtr hwnd, string app, string? idList);
}

class Canvas : Control
{
    public Action<Graphics>? Draw;

    public Canvas() => DoubleBuffered = true;

    protected override void OnPaint(PaintEventArgs e)
    {
        var g = e.Graphics;
        g.SmoothingMode = System.Drawing.Drawing2D.SmoothingMode.AntiAlias;
        g.TextRenderingHint = System.Drawing.Text.TextRenderingHint.AntiAliasGridFit;
        g.ScaleTransform(DeviceDpi / 96f, DeviceDpi / 96f);
        Draw?.Invoke(g);
    }
}

// A scrolling panel that glides to where the mouse wheel points instead of jumping.
class SmoothPanel : Panel
{
    readonly System.Windows.Forms.Timer glide = new() { Interval = 10 };
    float current, target;

    public SmoothPanel()
    {
        DoubleBuffered = true;
        glide.Tick += (_, _) =>
        {
            current += (target - current) * 0.22f;
            if (Math.Abs(target - current) < 0.6f) { current = target; glide.Stop(); }
            AutoScrollPosition = new Point(0, (int)MathF.Round(current));
        };
    }

    // Paints the panel and its labels in one pass, which stops flicker while moving.
    protected override CreateParams CreateParams
    {
        get
        {
            var p = base.CreateParams;
            p.ExStyle |= 0x02000000;
            return p;
        }
    }

    protected override void OnMouseWheel(MouseEventArgs e)
    {
        if (e is HandledMouseEventArgs handled) handled.Handled = true;
        if (!glide.Enabled) current = target = -AutoScrollPosition.Y;
        var max = Math.Max(0, DisplayRectangle.Height - ClientSize.Height);
        target = Math.Clamp(target - e.Delta * 0.8f * DeviceDpi / 96f, 0, max);
        glide.Start();
    }

    // Dragging the scrollbar takes over from a glide that is still running.
    protected override void OnScroll(ScrollEventArgs e)
    {
        glide.Stop();
        base.OnScroll(e);
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) glide.Dispose();
        base.Dispose(disposing);
    }
}
