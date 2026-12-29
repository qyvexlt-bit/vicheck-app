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
    static readonly Color Back = ColorTranslator.FromHtml("#04070F");
    static readonly Color Surface = ColorTranslator.FromHtml("#0A1122");
    static readonly Color Line = ColorTranslator.FromHtml("#1B294C");
    static readonly Color Ink = ColorTranslator.FromHtml("#EDF2FF");
    static readonly Color Muted = ColorTranslator.FromHtml("#8D9ABD");
    static readonly Color Accent = ColorTranslator.FromHtml("#3B74FF");

    const string Disclosure = """
        This scan runs only with your consent. It reads:
        • Running processes and their program files (name, hash)
        • Modules loaded in FiveM and their signatures
        • FiveM memory, read only, to find injected code (only its address and size are sent)
        • Files in the FiveM plugins and mods folders (all names, sizes, dates)
        • Prefetch, BAM, UserAssist, MuiCache and compatibility records of programs run
        • ShimCache and the Windows program launch log
        • The NTFS change journal for deleted and renamed files (only rule matches)
        • Headers of image, text, PDF, video and ini files in those folders, to find hidden programs
        • Installed driver services, and the PC maker and model (to spot virtual machines)
        • Recycle Bin, Downloads, Desktop and Temp (only rule matches)
        • Programs run from those folders and later deleted
        • Names of programs and archives there that came from Discord
        • Defender exclusions and status, boot security settings
        • Running drivers and their signatures
        • DNS cache and hosts file (only matches to banned domains or this panel are reported)
        • Signs of trace cleaning: Prefetch, event log clearing, key services
        • The inside of running, FiveM plugin and user folder programs, to find cheat code (contents are not sent)
        • File names inside zip archives in your folders (only rule matches)
        • Where downloaded files came from (only banned domains are reported)
        • PowerShell command history, for trace cleaning commands (the commands are not sent)
        • A SHA-256 fingerprint of each flagged file is sent, so staff can look it up
        • Where FiveM threads start, to find injected code
        • Overlay windows and windows hidden from screen capture (program path only)
        • Programs that start with Windows (only rule matches and unsigned ones)
        • Recent files list and crash reports (only rule matches)
        • Defender history of cheats and hack tools
        • PCI and USB device IDs (only DMA cards and programmable boards)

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
        ForeColor = Ink;
        Font = new Font("Segoe UI", 10);
        ShowConsent();
    }

    const int Side = 260;
    int stage;

    Canvas Sidebar() => new()
    {
        Size = new Size(Side, 640), BackColor = Surface,
        Draw = g =>
        {
            using var accent = new SolidBrush(Accent);
            using var ink = new SolidBrush(Ink);
            using var muted = new SolidBrush(Muted);
            using var line = new Pen(Line);
            using var brand = new Font("Segoe UI", 17, FontStyle.Bold);
            using var small = new Font("Segoe UI", 9);
            using var item = new Font("Segoe UI", 11);
            using var current = new Font("Segoe UI Semibold", 11);
            DrawMark(g, accent, Surface, 24, 27, 30);
            g.DrawString("Vicheck", brand, ink, 58, 27);
            g.DrawLine(line, Side - 1, 0, Side - 1, 640);
            string[] steps = ["Agreement", "Access code", "Scan", "Results"];
            for (var i = 0; i < steps.Length; i++)
            {
                var y = 112 + i * 40;
                if (i == stage) g.FillRectangle(accent, 0, y - 2, 3, 26);
                g.DrawString(steps[i], i == stage ? current : item, i == stage ? ink : muted, 28, y);
                if (i < stage) g.DrawString("✓", current, accent, Side - 46, y);
            }
            g.DrawString("Version " + Application.ProductVersion.Split('+')[0], small, muted, 28, 600);
        }
    };

    // The logo: a V drawn as a check, cut by the scan line. Designed on a 64 x 64 grid.
    static void DrawMark(Graphics g, Brush fill, Color behind, float x, float y, float size)
    {
        var k = size / 64f;
        PointF P(float px, float py) => new(x + px * k, y + py * k);
        g.FillPolygon(fill, new[] { P(6, 16), P(20, 16), P(28, 40), P(45, 8), P(60, 8), P(36, 56), P(20, 56) });
        using var cut = new SolidBrush(behind);
        g.FillRectangle(cut, x, y + 33 * k, size, 5 * k);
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
        var heading = new Label { Text = title, ForeColor = Ink, Font = new Font("Segoe UI Semibold", 18), AutoSize = true, Location = new Point(Side + 28, 20) };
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

    const string Outro = """


        Who sees the results
        The licensed staff member who created your code and the panel admins. A short summary (check name, verdict, counts) may be posted to the staff Discord channel. Results are deleted from the panel after 30 days.

        Results and decisions
        The scanner never bans anyone. Findings can be false positives and staff must review them.

        Your choice
        Running the scan is voluntary. Server rules may still apply if you decline. Ask the server staff about your data or earlier deletion.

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
            var title = line is "Before continuing" or "What the scan does" or "Who sees the results" or "Results and decisions" or "Your choice";
            var font = title ? new Font("Segoe UI Semibold", 11) : Font;
            var height = TextRenderer.MeasureText(line.Length == 0 ? " " : line, font, new Size(490 * DeviceDpi / 96, int.MaxValue), TextFormatFlags.WordBreak).Height * 96 / DeviceDpi;
            box.Controls.Add(new Label { Text = line, Font = font, Location = new Point(16, y), Size = new Size(500, height + 4), ForeColor = title ? Accent : Ink });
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
        canvas.Draw = g =>
        {
            using var ink = new SolidBrush(Ink);
            using var muted = new SolidBrush(Muted);
            using var accent = new SolidBrush(Accent);
            using var line = new SolidBrush(Line);
            using var title = new Font("Segoe UI Semibold", 18);
            using var big = new Font("Segoe UI Semibold", 44);
            using var text = new Font("Segoe UI", 11);
            g.DrawString("Scanning", title, ink, 26, 20);
            g.DrawString($"{(int)MathF.Round(shown)}%", big, ink, 22, 110);
            g.DrawString(step, text, accent, 30, 200);
            g.FillRectangle(line, 30, 232, 540, 4);
            g.FillRectangle(accent, 30, 232, 5.4f * shown, 4);
            // The latest finished parts, newest on top.
            var recent = done.TakeLast(8).Reverse().ToArray();
            for (var i = 0; i < recent.Length; i++)
            {
                var y = 268 + i * 36;
                g.DrawString(recent[i], text, muted, 30, y);
                g.DrawString("Done", text, muted, 528, y);
                g.FillRectangle(line, 30, y + 28, 540, 1);
            }
        };
        var progress = new Progress<(int Percent, string Step)>(p => {
            if (step != "Starting…") done.Add(step);
            (target, step) = (p.Percent, p.Step);
        });
        var task = Task.Run(() => new Scanner(session.Rules).Run(progress));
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
