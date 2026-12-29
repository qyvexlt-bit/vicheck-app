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
        • Prefetch, BAM and UserAssist records of programs run
        • Recycle Bin, Downloads, Desktop and Temp (only rule matches)
        • Programs run from those folders and later deleted
        • Defender exclusions and status, boot security settings
        • Running drivers and their signatures
        • DNS cache (only matches to banned domains are reported)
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
        ClientSize = new Size(600 * DeviceDpi / 96, 540 * DeviceDpi / 96);
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Back;
        ForeColor = Color.White;
        Font = new Font("Segoe UI", 10);
        ShowConsent();
    }

    void Page(string title, params Control[] body)
    {
        Controls.Clear();
        var heading = new Label { Text = title, ForeColor = Accent, Font = new Font("Segoe UI Semibold", 20), AutoSize = true, Location = new Point(28, 20) };
        Controls.Add(heading);
        Controls.AddRange(body);
        foreach (var c in Controls.Cast<Control>()) c.Scale(new SizeF(DeviceDpi / 96f, DeviceDpi / 96f));
    }

    static Label Info(string text, int y, int height) =>
        new() { Text = text, Location = new Point(30, y), Size = new Size(540, height) };

    static Button Primary(string text) => new()
    {
        Text = text, Location = new Point(30, 470), Size = new Size(540, 44), FlatStyle = FlatStyle.Flat,
        BackColor = Accent, ForeColor = Back, Font = new Font("Segoe UI Semibold", 11), Cursor = Cursors.Hand
    };

    void ShowConsent()
    {
        var agree = Primary("I agree");
        agree.Click += (_, _) => ShowCode();
        Page("Vicheck Scanner", Info(Disclosure, 72, 390), agree);
    }

    void ShowCode()
    {
        var code = new TextBox
        {
            MaxLength = 6, CharacterCasing = CharacterCasing.Upper, TextAlign = HorizontalAlignment.Center,
            Font = new Font("Consolas", 28), Location = new Point(150, 180), Width = 300,
            BackColor = Color.FromArgb(22, 25, 30), ForeColor = Color.White, BorderStyle = BorderStyle.FixedSingle
        };
        var status = Info("", 260, 80);
        var start = Primary("Start scan");
        start.Click += async (_, _) =>
        {
            if (code.Text.Length != 6 || !code.Text.All(char.IsAsciiDigit))
            {
                status.Text = "Enter the 6-digit code.";
                return;
            }
            start.Enabled = code.Enabled = false;
            status.Text = "Checking code…";
            try { var session = await Api.Start(code.Text);
                await Correct(code.Text);
                await Scan(session); }
            catch (Exception e)
            {
                status.Text = "Could not start: " + e.Message;
                start.Enabled = code.Enabled = true;
            }
        };
        Page("Enter your code", Info("Type the code you were given.", 120, 40), code, status, start);
        AcceptButton = start;
    }

    Canvas NewCanvas()
    {
        var canvas = new Canvas { Size = new Size(600, 540) };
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
        canvas.Draw = g =>
        {
            Center(g, $"{(int)MathF.Round(shown)}%", 64, Color.White, 300, 200);
            using var track = new Pen(Color.FromArgb(34, 38, 45), 14) { StartCap = System.Drawing.Drawing2D.LineCap.Round, EndCap = System.Drawing.Drawing2D.LineCap.Round };
            using var fill = (Pen)track.Clone();
            fill.Color = Accent;
            g.DrawLine(track, 70, 300, 530, 300);
            if (shown > 0.5f) g.DrawLine(fill, 70, 300, 70 + 4.6f * shown, 300);
            Center(g, step, 12, Color.Silver, 300, 345);
        };
        var progress = new Progress<(int Percent, string Step)>(p => (target, step) = (p.Percent, p.Step));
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
            retry.Scale(new SizeF(DeviceDpi / 96f, DeviceDpi / 96f));
            retry.Click += async (_, _) => await Upload(token, findings);
            Controls.Add(retry);
        }
    }

    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    static extern int SetWindowTheme(IntPtr hwnd, string app, string idList);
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
