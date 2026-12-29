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
    static readonly Color Back = ColorTranslator.FromHtml("#0B0D10");
    static readonly Color Accent = ColorTranslator.FromHtml("#FF4A36");

    const string Disclosure = """
        This scan runs only with your consent. It reads:
        • Running processes and their program files (name, hash)
        • Modules loaded in FiveM and their signatures
        • Files in the FiveM plugins and mods folders (all names, sizes, dates)
        • Prefetch, BAM, UserAssist, MuiCache and compatibility records of programs run
        • Headers of image, text, PDF, video and ini files in those folders, to find hidden programs
        • Installed driver services, and the PC maker and model (to spot virtual machines)
        • Recycle Bin, Downloads, Desktop and Temp (only rule matches)
        • Programs run from those folders and later deleted
        • Names of programs and archives there that came from Discord
        • Defender exclusions and status, boot security settings
        • Running drivers and their signatures
        • DNS cache and hosts file (only matches to banned domains or this panel are reported)
        • Signs of trace cleaning: Prefetch, event log clearing, key services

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
        Round(this, 28 * DeviceDpi / 96);
        ForeColor = Color.White;
        Font = new Font("Segoe UI", 10);
        ShowConsent();
    }

    const int Side = 260;
    int stage;

    Canvas Sidebar() => new()
    {
        Size = new Size(Side, 640), BackColor = Color.FromArgb(16, 19, 24),
        Draw = g =>
        {
            using var halo = new System.Drawing.Drawing2D.GraphicsPath();
            halo.AddEllipse(-180, -180, 420, 360);
            using var glow = new System.Drawing.Drawing2D.PathGradientBrush(halo) { CenterColor = Color.FromArgb(90, Accent), SurroundColors = [Color.Transparent] };
            g.FillPath(glow, halo);
            using var accent = new SolidBrush(Accent);
            using var idle = new SolidBrush(Color.FromArgb(34, 38, 45));
            using var brand = new Font("Segoe UI", 22, FontStyle.Bold);
            using var small = new Font("Segoe UI", 9);
            using var item = new Font("Segoe UI Semibold", 11);
            g.DrawString("VICHECK", brand, Brushes.White, 24, 28);
            g.DrawString("PC integrity scanner", small, Brushes.Gray, 28, 70);
            string[] steps = ["Agreement", "Access code", "Scan", "Results"];
            for (var i = 0; i < steps.Length; i++)
            {
                var y = 140 + i * 60;
                g.FillEllipse(i <= stage ? accent : idle, 28, y, 30, 30);
                Center(g, i < stage ? "✓" : (i + 1).ToString(), 10, Color.White, 43, y + 15);
                g.DrawString(steps[i], item, i == stage ? Brushes.White : Brushes.Gray, 70, y + 4);
            }
            g.DrawString("Version " + Application.ProductVersion.Split('+')[0], small, Brushes.DimGray, 28, 600);
        }
    };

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
    Canvas WindowDots()
    {
        var dots = new Canvas { Location = new Point(776, 14), Size = new Size(68, 24), Cursor = Cursors.Hand };
        dots.Draw = g =>
        {
            using var yellow = new SolidBrush(Color.FromArgb(255, 188, 46));
            using var red = new SolidBrush(Accent);
            g.FillEllipse(yellow, 10, 4, 16, 16);
            g.FillEllipse(red, 42, 4, 16, 16);
        };
        dots.MouseClick += (_, e) =>
        {
            if (e.X < dots.Width / 2) WindowState = FormWindowState.Minimized;
            else Close();
        };
        return dots;
    }

    void Page(string title, params Control[] body)
    {
        Controls.Clear();
        var heading = new Label { Text = title, ForeColor = Accent, Font = new Font("Segoe UI Semibold", 20), AutoSize = true, Location = new Point(Side + 28, 20) };
        foreach (var c in body) c.Left += Side;
        var side = Sidebar();
        Drag(side);
        Drag(heading);
        Controls.Add(WindowDots());
        Controls.Add(side);
        Controls.Add(heading);
        Controls.AddRange(body);
        Controls[0].BringToFront();
        foreach (var c in Controls.Cast<Control>().ToArray())
        {
            c.Scale(new SizeF(DeviceDpi / 96f, DeviceDpi / 96f));
            if (c is Button) Round(c, c.Height);
            if (c is Panel) Round(c, 32 * DeviceDpi / 96);
        }
    }

    static Label Info(string text, int y, int height) =>
        new() { Text = text, Location = new Point(30, y), Size = new Size(540, height) };

    static Button Primary(string text) => new()
    {
        Text = text, Location = new Point(30, 550), Size = new Size(540, 48), FlatStyle = FlatStyle.Flat, FlatAppearance = { BorderSize = 0 },
        BackColor = Accent, ForeColor = Back, Font = new Font("Segoe UI Semibold", 11), Cursor = Cursors.Hand
    };

    const string Intro = """
        00  BEFORE CONTINUING
        Read this agreement to the end. By pressing "I Agree" you accept it. If you do not agree, press "Decline & Exit" and nothing is scanned or sent. If you are under 18, ask a parent or guardian first.

        01  WHAT THE SCAN DOES
        """;

    const string Outro = """


        02  WHO SEES THE RESULTS
        The licensed staff member who created your code and the panel admins. A short summary (check name, verdict, counts) may be posted to the staff Discord channel. Results are deleted from the panel after 30 days.

        03  RESULTS AND DECISIONS
        The scanner never bans anyone. Findings can be false positives and staff must review them.

        04  YOUR CHOICE
        Running the scan is voluntary. Server rules may still apply if you decline. Ask the server staff about your data or earlier deletion.

        Website and privacy notice: vicheck.xyz
        """;

    static Button Secondary(string text) => new()
    {
        Text = text, Location = new Point(30, 550), Size = new Size(260, 48), FlatStyle = FlatStyle.Flat, FlatAppearance = { BorderSize = 0 },
        BackColor = Color.FromArgb(28, 32, 40), ForeColor = Color.Silver, Font = new Font("Segoe UI Semibold", 11), Cursor = Cursors.Hand
    };

    void ShowConsent()
    {
        stage = 0;
        var box = new SmoothPanel { Location = new Point(30, 100), Size = new Size(540, 435), AutoScroll = true, BackColor = Color.FromArgb(18, 21, 26) };
        var y = 16;
        foreach (var line in (Intro + "\n" + Disclosure + Outro).Split('\n').Select(l => l.TrimEnd('\r')))
        {
            var title = line.Length > 2 && char.IsDigit(line[0]) && char.IsDigit(line[1]);
            var font = title ? new Font("Consolas", 11, FontStyle.Bold) : Font;
            var height = TextRenderer.MeasureText(line.Length == 0 ? " " : line, font, new Size(490 * DeviceDpi / 96, int.MaxValue), TextFormatFlags.WordBreak).Height * 96 / DeviceDpi;
            box.Controls.Add(new Label { Text = line, Font = font, Location = new Point(16, y), Size = new Size(500, height + 4), ForeColor = title ? Accent : Color.Gainsboro });
            y += height + (title ? 12 : 4);
        }
        var read = new Label { Text = "0% read", Location = new Point(440, 66), Size = new Size(130, 24), TextAlign = ContentAlignment.MiddleCenter, ForeColor = Accent, BackColor = Color.FromArgb(48, 22, 22) };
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
        Page("License Agreement", Info("Scroll to the bottom to continue.", 68, 24), read, box, decline, agree);
        read.BringToFront();
        Round(read, read.Height);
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
                var x = 87 + i * 70 + (i > 2 ? 16 : 0);
                var active = i == code.TextLength && code.Enabled;
                using var back = new SolidBrush(Color.FromArgb(18, 21, 26));
                using var border = new Pen(active || i < code.TextLength ? Accent : Color.FromArgb(48, 53, 62), active ? 3 : 1.5f);
                using var tile = Pill(new RectangleF(x, 10, 58, 76), 28);
                g.FillPath(back, tile);
                g.DrawPath(border, tile);
                if (i < code.TextLength) Center(g, code.Text[i].ToString(), 30, Color.White, x + 29, 48);
                else if (active && blink) Center(g, "|", 24, Accent, x + 29, 46);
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
                await Correct(code.Text);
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

    // The six digits fly in from both sides, then "Correct" fades in.
    async Task Correct(string code)
    {
        AcceptButton = null;
        stage = 2;
        var canvas = NewCanvas();
        var clock = System.Diagnostics.Stopwatch.StartNew();
        canvas.Draw = g =>
        {
            var t = clock.ElapsedMilliseconds / 1000f;
            for (var i = 0; i < code.Length; i++)
            {
                var p = Math.Clamp((t - i * 0.08f) / 0.6f, 0f, 1f);
                var e = 1 - MathF.Pow(1 - p, 3);
                var fromX = i < 3 ? -80f : 680f;
                var fromY = 40f + i * 90;
                Center(g, code[i].ToString(), 40, Color.White, fromX + (175 + i * 50 - fromX) * e, fromY + (230 - fromY) * e);
            }
            var alpha = (int)(255 * Math.Clamp((t - 1.1f) / 0.4f, 0f, 1f));
            Center(g, "✓ Correct", 24, Color.FromArgb(alpha, Accent), 300, 320);
        };
        while (clock.ElapsedMilliseconds < 2200)
        {
            canvas.Invalidate();
            await Task.Delay(16);
        }
    }

    async Task Scan(StartResponse session)
    {
        var canvas = NewCanvas();
        var (target, step, shown) = (0, "Starting…", 0f);
        var done = new List<string>();
        canvas.Draw = g =>
        {
            Center(g, $"{(int)MathF.Round(shown)}%", 64, Color.White, 300, 200);
            using var track = new Pen(Color.FromArgb(34, 38, 45), 14) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round };
            using var fill = (Pen)track.Clone();
            fill.Color = Accent;
            g.DrawLine(track, 70, 300, 530, 300);
            if (shown > 0.5f) g.DrawLine(fill, 70, 300, 70 + 4.6f * shown, 300);
            Center(g, step, 12, Color.Silver, 300, 345);
            var recent = done.TakeLast(5).ToArray();
            for (var i = 0; i < recent.Length; i++)
                Center(g, "✓  " + recent[i], 11, Color.FromArgb(70 + i * 45, Color.White), 300, 385 + i * 27);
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
