using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace VaqyronDashboard;

internal static class Program
{
    private static readonly string[] AllowedExternalHosts =
    {
        "vaqyron.com",
        "explorer.vaqyron.com",
    };

    [STAThread]
    private static int Main(string[] args)
    {
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        ApplicationConfiguration.Initialize();

        string? targetUrl = null;
        bool smokeTest = false;
        string? smokeOutPath = null;

        for (int i = 0; i < args.Length; i++)
        {
            if (args[i] == "--url" && i + 1 < args.Length)
                targetUrl = args[++i];
            else if (args[i] == "--smoke-test")
                smokeTest = true;
            else if (args[i] == "--smoke-out" && i + 1 < args.Length)
                smokeOutPath = args[++i];
        }

        // Verify Evergreen WebView2 runtime availability
        string? wv2Version = null;
        try
        {
            wv2Version = CoreWebView2Environment.GetAvailableBrowserVersionString();
        }
        catch
        {
            wv2Version = null;
        }

        if (string.IsNullOrWhiteSpace(wv2Version))
        {
            if (smokeTest) return 2;
            MessageBox.Show(
                "Microsoft Edge WebView2 Runtime is not installed on this machine.\n\n" +
                "Please install the Microsoft Edge WebView2 Evergreen Runtime from Microsoft to launch the VAQYRON Dashboard.",
                "VAQYRON Dashboard — WebView2 Required",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return 2;
        }

        if (string.IsNullOrWhiteSpace(targetUrl))
        {
            MessageBox.Show(
                "No live local bridge URL provided (--url http://127.0.0.1:<port>/?boot=<token>).",
                "VAQYRON Dashboard",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information);
            return 1;
        }

        if (!Uri.TryCreate(targetUrl, UriKind.Absolute, out Uri? launchUri)
            || launchUri.Scheme != Uri.UriSchemeHttp
            || launchUri.Host != "127.0.0.1")
        {
            return 3; // Strict loopback-only launch policy
        }

        using var form = new DashboardForm(launchUri, wv2Version, smokeTest, smokeOutPath);
        Application.Run(form);
        return form.ExitCode;
    }

    private sealed class DashboardForm : Form
    {
        private readonly Uri _launchUri;
        private readonly string _wv2Version;
        private readonly bool _smokeTest;
        private readonly string? _smokeOutPath;
        private readonly WebView2 _webView;
        private readonly NotifyIcon _trayIcon;
        private bool _allowExit;

        public int ExitCode { get; private set; } = 0;

        public DashboardForm(Uri launchUri, string wv2Version, bool smokeTest, string? smokeOutPath)
        {
            _launchUri = launchUri;
            _wv2Version = wv2Version;
            _smokeTest = smokeTest;
            _smokeOutPath = smokeOutPath;

            Text = "VAQYRON — Windows Mining Dashboard (TESTNET BETA)";
            Icon? appIcon = null;
            try
            {
                appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            }
            catch
            {
                appIcon = null;
            }
            if (appIcon != null)
            {
                Icon = appIcon;
            }
            AutoScaleMode = AutoScaleMode.Dpi;
            Rectangle workArea = Screen.PrimaryScreen?.WorkingArea ?? new Rectangle(0, 0, 1366, 768);
            int initW = Math.Min(1280, Math.Max(820, (int)(workArea.Width * 0.88)));
            int initH = Math.Min(820, Math.Max(560, (int)(workArea.Height * 0.88)));
            Size = new Size(initW, initH);
            MinimumSize = new Size(Math.Min(820, workArea.Width), Math.Min(560, workArea.Height));
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = Color.FromArgb(9, 13, 18);

            _webView = new WebView2 { Dock = DockStyle.Fill };
            Controls.Add(_webView);

            // Native Windows System Tray integration (Shell_NotifyIconW via NotifyIcon)
            var trayMenu = new ContextMenuStrip();
            trayMenu.Items.Add("Open VAQYRON Dashboard", null, (_, _) => RestoreWindow());
            trayMenu.Items.Add(new ToolStripSeparator());
            trayMenu.Items.Add("Exit Dashboard", null, (_, _) =>
            {
                _allowExit = true;
                Close();
            });

            _trayIcon = new NotifyIcon
            {
                Text = "VAQYRON Miner (TESTNET BETA)",
                Icon = appIcon ?? SystemIcons.Application,
                ContextMenuStrip = trayMenu,
                Visible = !smokeTest,
            };
            _trayIcon.DoubleClick += (_, _) => RestoreWindow();

            if (smokeTest)
            {
                ShowInTaskbar = false;
                WindowState = FormWindowState.Minimized;
            }

            Load += async (_, _) => await InitializeWebViewAsync();
        }

        private void RestoreWindow()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!_smokeTest && !_allowExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                return;
            }
            _trayIcon.Visible = false;
            _trayIcon.Dispose();
            base.OnFormClosing(e);
        }

        private async Task InitializeWebViewAsync()
        {
            try
            {
                string userDataDir = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "VAQYRON",
                    "dashboard-webview2");
                var env = await CoreWebView2Environment.CreateAsync(null, userDataDir);
                await _webView.EnsureCoreWebView2Async(env);

                var settings = _webView.CoreWebView2.Settings;
                settings.AreDevToolsEnabled = false;
                settings.AreDefaultContextMenusEnabled = false;
                settings.IsStatusBarEnabled = false;
                settings.IsZoomControlEnabled = false;

                // Enforce strict navigation allowlist
                _webView.CoreWebView2.NavigationStarting += (_, args) =>
                {
                    if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out Uri? dest))
                    {
                        args.Cancel = true;
                        return;
                    }
                    bool isLocalBridge = dest.Scheme == Uri.UriSchemeHttp
                        && dest.Host == "127.0.0.1"
                        && dest.Port == _launchUri.Port;
                    if (!isLocalBridge)
                    {
                        args.Cancel = true;
                        if (dest.Scheme == Uri.UriSchemeHttps
                            && Array.Exists(AllowedExternalHosts, h => h.Equals(dest.Host, StringComparison.OrdinalIgnoreCase)))
                        {
                            Process.Start(new ProcessStartInfo(dest.AbsoluteUri) { UseShellExecute = true });
                        }
                    }
                };

                _webView.CoreWebView2.NewWindowRequested += (_, args) =>
                {
                    args.Handled = true;
                    if (Uri.TryCreate(args.Uri, UriKind.Absolute, out Uri? dest)
                        && dest.Scheme == Uri.UriSchemeHttps
                        && Array.Exists(AllowedExternalHosts, h => h.Equals(dest.Host, StringComparison.OrdinalIgnoreCase)))
                    {
                        Process.Start(new ProcessStartInfo(dest.AbsoluteUri) { UseShellExecute = true });
                    }
                };

                if (_smokeTest)
                {
                    _webView.CoreWebView2.NavigationCompleted += async (_, navArgs) =>
                    {
                        try
                        {
                            await Task.Delay(1200); // Allow live poll cycle to render
                            string title = await _webView.CoreWebView2.ExecuteScriptAsync("document.title");
                            string badge = await _webView.CoreWebView2.ExecuteScriptAsync(
                                "document.getElementById('liveConnBadge')?.textContent || ''");
                            string hr = await _webView.CoreWebView2.ExecuteScriptAsync(
                                "document.getElementById('heroHashrate')?.textContent || ''");
                            using var self = Process.GetCurrentProcess();
                            double memMb = Math.Round(self.WorkingSet64 / (1024.0 * 1024.0), 2);
                            if (!string.IsNullOrWhiteSpace(_smokeOutPath))
                            {
                                string json = $"{{\"ok\":{(navArgs.IsSuccess ? "true" : "false")},\"webview2_version\":\"{_wv2Version}\",\"title\":{title},\"live_badge\":{badge},\"hashrate_text\":{hr},\"exe_working_set_mb\":{memMb}}}";
                                File.WriteAllText(_smokeOutPath, json);
                            }
                            ExitCode = navArgs.IsSuccess ? 0 : 4;
                        }
                        catch
                        {
                            ExitCode = 5;
                        }
                        finally
                        {
                            _allowExit = true;
                            Close();
                        }
                    };
                }

                _webView.CoreWebView2.Navigate(_launchUri.AbsoluteUri);
            }
            catch
            {
                ExitCode = 6;
                _allowExit = true;
                Close();
            }
        }
    }
}
