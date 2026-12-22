using System;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Aot3RuInstaller
{
    public sealed class InstallerForm : Form
    {
        private readonly TextBox _txtPath;
        private readonly Button _btnBrowse;
        private readonly Label _lblStatus;
        private readonly ProgressBar _progress;
        private readonly TextBox _txtLog;
        private readonly Button _btnInstall;
        private readonly Button _btnUninstall;
        private bool _busy;

        public InstallerForm()
        {
            Text = "Attack on Titan 3 — Русификатор v" + Aot3Patcher.AppVersion;
            StartPosition = FormStartPosition.CenterScreen;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            ClientSize = new Size(580, 440);
            BackColor = Color.FromArgb(245, 246, 248);
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            // Header panel
            var header = new Panel
            {
                Dock = DockStyle.Top,
                Height = 76,
                BackColor = Color.FromArgb(24, 30, 38)
            };
            var lblTitle = new Label
            {
                Text = "Attack on Titan 3 — Русская локализация",
                ForeColor = Color.White,
                Font = new Font("Segoe UI Semibold", 13.5f, FontStyle.Bold),
                AutoSize = true,
                Location = new Point(18, 14)
            };
            var lblSub = new Label
            {
                Text = "44 422 строки • Пропорциональный шрифт • Муж./жен. род ГГ • Слот «Русский»",
                ForeColor = Color.FromArgb(182, 194, 207),
                Font = new Font("Segoe UI", 8.8f),
                AutoSize = true,
                Location = new Point(20, 44)
            };
            header.Controls.Add(lblTitle);
            header.Controls.Add(lblSub);
            Controls.Add(header);

            // Folder selector
            var lblDir = new Label
            {
                Text = "Папка с установленной игрой (где лежит AOT3.exe):",
                AutoSize = true,
                Location = new Point(20, 92),
                ForeColor = Color.FromArgb(40, 46, 54)
            };
            Controls.Add(lblDir);

            _txtPath = new TextBox
            {
                Location = new Point(20, 116),
                Size = new Size(442, 26),
                Font = new Font("Segoe UI", 9.5f)
            };
            _txtPath.TextChanged += (s, e) => UpdatePathStatus();
            Controls.Add(_txtPath);

            _btnBrowse = new Button
            {
                Text = "Обзор...",
                Location = new Point(470, 114),
                Size = new Size(90, 29),
                FlatStyle = FlatStyle.System
            };
            _btnBrowse.Click += OnBrowse;
            Controls.Add(_btnBrowse);

            _lblStatus = new Label
            {
                Location = new Point(20, 148),
                Size = new Size(540, 22),
                Font = new Font("Segoe UI", 9f)
            };
            Controls.Add(_lblStatus);

            // Progress bar
            _progress = new ProgressBar
            {
                Location = new Point(20, 176),
                Size = new Size(540, 20),
                Minimum = 0,
                Maximum = 100
            };
            Controls.Add(_progress);

            // Log output
            _txtLog = new TextBox
            {
                Location = new Point(20, 206),
                Size = new Size(540, 164),
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BackColor = Color.White,
                ForeColor = Color.FromArgb(36, 41, 47),
                Font = new Font("Consolas", 8.8f)
            };
            Controls.Add(_txtLog);

            // Action buttons
            _btnInstall = new Button
            {
                Text = "Установить русификатор",
                Location = new Point(20, 384),
                Size = new Size(262, 38),
                BackColor = Color.FromArgb(31, 111, 74),
                ForeColor = Color.White,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI Semibold", 10f, FontStyle.Bold),
                Cursor = Cursors.Hand
            };
            _btnInstall.FlatAppearance.BorderSize = 0;
            _btnInstall.Click += OnInstall;
            Controls.Add(_btnInstall);

            _btnUninstall = new Button
            {
                Text = "Удалить / Вернуть оригинал",
                Location = new Point(298, 384),
                Size = new Size(262, 38),
                BackColor = Color.FromArgb(228, 232, 238),
                ForeColor = Color.FromArgb(40, 46, 54),
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f),
                Cursor = Cursors.Hand
            };
            _btnUninstall.FlatAppearance.BorderColor = Color.FromArgb(196, 202, 210);
            _btnUninstall.Click += OnUninstall;
            Controls.Add(_btnUninstall);

            // Auto-detect game folder
            string detected = Aot3Patcher.AutoDetectGameDir();
            if (!string.IsNullOrEmpty(detected))
            {
                _txtPath.Text = detected;
                AppendLog("Автоматически найдена папка Steam: " + detected);
            }
            else
            {
                AppendLog("Папка AOT3 не найдена автоматически. Выберите её вручную через «Обзор...».");
            }
            UpdatePathStatus();
        }

        private void OnBrowse(object sender, EventArgs e)
        {
            using (var dlg = new FolderBrowserDialog())
            {
                dlg.Description = "Выберите папку с установленной игрой Attack on Titan 3 (где находится AOT3.exe)";
                if (Directory.Exists(_txtPath.Text)) dlg.SelectedPath = _txtPath.Text;
                if (dlg.ShowDialog(this) == DialogResult.OK)
                    _txtPath.Text = dlg.SelectedPath;
            }
        }

        private void UpdatePathStatus()
        {
            if (_busy) return;
            string dir = _txtPath.Text.Trim();
            bool valid = Aot3Patcher.IsValidGameDir(dir);
            bool hasBak = valid && Aot3Patcher.HasBackup(dir);

            if (!valid)
            {
                _lblStatus.Text = "✖ В папке не найдены AOT3.exe / asset\\archive\\data1.arc / data4.arc";
                _lblStatus.ForeColor = Color.FromArgb(178, 42, 42);
                _btnInstall.Enabled = false;
                _btnUninstall.Enabled = false;
            }
            else if (hasBak)
            {
                _lblStatus.Text = "✔ Игра найдена • Обнаружены резервные копии (.bak) — можно обновить или удалить";
                _lblStatus.ForeColor = Color.FromArgb(25, 110, 68);
                _btnInstall.Enabled = true;
                _btnUninstall.Enabled = true;
            }
            else
            {
                _lblStatus.Text = "✔ Игра найдена • При установке автоматически создастся бэкап оригиналов";
                _lblStatus.ForeColor = Color.FromArgb(25, 110, 68);
                _btnInstall.Enabled = true;
                _btnUninstall.Enabled = false;
            }
        }

        private void SetBusy(bool busy)
        {
            _busy = busy;
            _txtPath.Enabled = !busy;
            _btnBrowse.Enabled = !busy;
            _btnInstall.Enabled = !busy;
            _btnUninstall.Enabled = !busy;
            if (!busy) UpdatePathStatus();
        }

        private void AppendLog(string msg)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<string>(AppendLog), msg);
                return;
            }
            _txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + msg + Environment.NewLine);
        }

        private void SetProgress(int val)
        {
            if (InvokeRequired)
            {
                BeginInvoke(new Action<int>(SetProgress), val);
                return;
            }
            _progress.Value = Math.Max(0, Math.Min(100, val));
        }

        private async void OnInstall(object sender, EventArgs e)
        {
            string dir = _txtPath.Text.Trim();
            SetBusy(true);
            SetProgress(0);
            AppendLog("=== Начало установки русификатора ===");

            try
            {
                var res = await Task.Run(() => Aot3Patcher.Install(dir, null, SetProgress, AppendLog));
                MessageBox.Show(
                    this,
                    string.Format(
                        "Русификатор успешно установлен!\n\n" +
                        "Папка игры: {0}\n" +
                        "Обновлено текстовых файлов: {1} ({2} строк).\n" +
                        "Откалибровано SDF-глифов шрифта: {3}.\n\n" +
                        "Как включить русский язык в игре:\n" +
                        "1. Запустите A.O.T. 3\n" +
                        "2. Откройте Display Language / Settings → Язык интерфейса\n" +
                        "3. Выберите «Русский» (бывший слот Français).{4}",
                        dir,
                        res.Data1FilesPatched + res.Data4FilesPatched,
                        res.Data1StringsPatched + res.Data4StringsPatched,
                        res.FontGlyphsFixed,
                        res.Warnings.Count == 0 ? "" : "\n\nВнимание:\n• " + string.Join("\n• ", res.Warnings.ToArray())),
                    "Установка завершена",
                    MessageBoxButtons.OK,
                    res.Warnings.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
            catch (UnauthorizedAccessException)
            {
                AppendLog("ОШИБКА: Нет прав на запись в папку игры.");
                OfferAdminRestart("Нет прав на запись в папку с игрой (обычно это бывает в C:\\Program Files (x86)).\n\nПерезапустить установщик от имени администратора?");
            }
            catch (Exception ex)
            {
                AppendLog("ОШИБКА: " + ex.Message);
                MessageBox.Show(this, ex.Message, "Ошибка установки", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private async void OnUninstall(object sender, EventArgs e)
        {
            string dir = _txtPath.Text.Trim();
            var confirm = MessageBox.Show(
                this,
                "Восстановить оригинальные архивы data1.arc и data4.arc из резервной копии?",
                "Удаление русификатора",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            if (confirm != DialogResult.Yes) return;

            SetBusy(true);
            SetProgress(0);
            AppendLog("=== Восстановление оригинальных файлов ===");

            try
            {
                await Task.Run(() => Aot3Patcher.Uninstall(dir, SetProgress, AppendLog));
                MessageBox.Show(
                    this,
                    "Оригинальные файлы игры успешно восстановлены.",
                    "Удаление завершено",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
            }
            catch (UnauthorizedAccessException)
            {
                AppendLog("ОШИБКА: Нет прав на запись в папку игры.");
                OfferAdminRestart("Нет прав на восстановление файлов в папке игры.\n\nПерезапустить установщик от имени администратора?");
            }
            catch (Exception ex)
            {
                AppendLog("ОШИБКА: " + ex.Message);
                MessageBox.Show(this, ex.Message, "Ошибка удаления", MessageBoxButtons.OK, MessageBoxIcon.Error);
            }
            finally
            {
                SetBusy(false);
            }
        }

        private void OfferAdminRestart(string message)
        {
            var res = MessageBox.Show(this, message, "Требуются права администратора", MessageBoxButtons.YesNo, MessageBoxIcon.Warning);
            if (res == DialogResult.Yes)
            {
                try
                {
                    var psi = new System.Diagnostics.ProcessStartInfo
                    {
                        FileName = Application.ExecutablePath,
                        UseShellExecute = true,
                        Verb = "runas"
                    };
                    System.Diagnostics.Process.Start(psi);
                    Close();
                }
                catch { }
            }
        }
    }

    internal static class Program
    {
        [DllImport("user32.dll")]
        private static extern bool SetProcessDPIAware();

        [DllImport("kernel32.dll")]
        private static extern bool AttachConsole(int dwProcessId);

        [STAThread]
        public static int Main(string[] args)
        {
            if (args != null && args.Length > 0)
            {
                AttachConsole(-1);
                return RunCli(args);
            }

            try { SetProcessDPIAware(); } catch { }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new InstallerForm());
            return 0;
        }

        private static int RunCli(string[] args)
        {
            try
            {
                string mode = null;
                string gameDir = null;
                string extDir = null;

                for (int i = 0; i < args.Length; i++)
                {
                    string a = args[i].ToLowerInvariant();
                    if (a == "--install" || a == "-i")
                    {
                        mode = "install";
                        if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) gameDir = args[++i];
                    }
                    else if (a == "--auto-install")
                    {
                        mode = "install";
                    }
                    else if (a == "--check")
                    {
                        mode = "check";
                        if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) gameDir = args[++i];
                    }
                    else if (a == "--uninstall" || a == "-u")
                    {
                        mode = "uninstall";
                        if (i + 1 < args.Length && !args[i + 1].StartsWith("-")) gameDir = args[++i];
                    }
                    else if (a == "--translations" || a == "-t")
                    {
                        if (i + 1 < args.Length) extDir = args[++i];
                    }
                    else if (a == "--help" || a == "-h" || a == "/?")
                    {
                        PrintHelp();
                        return 0;
                    }
                }

                if (mode == null)
                {
                    PrintHelp();
                    return 1;
                }

                if (string.IsNullOrWhiteSpace(gameDir))
                {
                    gameDir = Aot3Patcher.AutoDetectGameDir();
                    if (string.IsNullOrWhiteSpace(gameDir))
                    {
                        Console.Error.WriteLine("ERROR: Could not auto-detect AOT3 folder. Pass path explicitly.");
                        return 2;
                    }
                }

                if (mode == "check")
                {
                    var res = Aot3Patcher.Check(gameDir, extDir, m => Console.WriteLine(m));
                    Console.WriteLine(res.Warnings.Count == 0 ? "OK: ready to install." : "OK with warnings: " + res.Warnings.Count);
                    return 0;
                }
                else if (mode == "install")
                {
                    var res = Aot3Patcher.Install(gameDir, extDir, null, m => Console.WriteLine(m));
                    Console.WriteLine(string.Format("OK: patched {0} files ({1} strings).",
                        res.Data1FilesPatched + res.Data4FilesPatched,
                        res.Data1StringsPatched + res.Data4StringsPatched));
                    return 0;
                }
                else
                {
                    Aot3Patcher.Uninstall(gameDir, null, m => Console.WriteLine(m));
                    Console.WriteLine("OK: original archives restored.");
                    return 0;
                }
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("ERROR: " + ex.Message);
                return 1;
            }
        }

        private static void PrintHelp()
        {
            Console.WriteLine("Attack on Titan 3 Russian Localization Installer v" + Aot3Patcher.AppVersion);
            Console.WriteLine("Usage:");
            Console.WriteLine("  AOT3_RuInstaller.exe                                (launch GUI)");
            Console.WriteLine("  AOT3_RuInstaller.exe --install [gameDir]            (install Russian localization)");
            Console.WriteLine("  AOT3_RuInstaller.exe --check [gameDir]              (dry run: test compatibility, change nothing)");
            Console.WriteLine("  AOT3_RuInstaller.exe --uninstall [gameDir]          (restore original archives)");
            Console.WriteLine("  AOT3_RuInstaller.exe --install [gameDir] --translations <tsvDir>");
        }
    }
}
