using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Protector.Core;
using Protector.Mac.Platform;
using Protector.Mac.Services;

namespace Protector.Mac.Views;

public partial class HardenView : UserControl
{
    private enum Phase { Idle, Ready, Running, Done, Error }

    private EnginePaths? _paths;
    private EngineRunner? _runner;
    private CancellationTokenSource? _cts;
    private string? _inputApk;
    private string? _lastOutputApk;
    private string? _lastSizeReport;
    private string? _lastProtectLog;
    private string? _lastPackageName;
    private Phase _phase = Phase.Idle;
    private readonly Stopwatch _jobWatch = new();
    private ProtectLogWriter? _logWriter;
    private bool _userOverrideSoBudget;
    private bool _userOverrideIndustryAutoVmp;
    private bool _applyingPreset;
    private bool _installBusy;

    private readonly ConcurrentQueue<string> _logQueue = new();
    private readonly object _logUiGate = new();
    private DispatcherTimer? _logFlushTimer;
    private readonly StringBuilder _logUiBuffer = new();

    public HardenView()
    {
        InitializeComponent();
        AddHandler(DragDrop.DropEvent, DropZone_Drop);
        AddHandler(DragDrop.DragOverEvent, DropZone_DragOver);
        ApplyLabels();
        IndustryAutoVmpBox.IsCheckedChanged += IndustryAutoVmp_Changed;
        LoadSignPrefs();
        UpdateChrome();
        Loc.LanguageChanged += () => Dispatcher.UIThread.Post(ApplyLabels);
    }

    public void BindEngine(EnginePaths paths) => _paths = paths;

    public void RefreshLabels() => ApplyLabels();

    private void ApplyLabels()
    {
        TitleStep1.Text = Loc.DropHint;
        DropHintText.Text = Loc.DropHint;
        DropSubText.Text = Loc.DropZoneSub;
        PickApkBtn.Content = Loc.SelectApk;
        ClearApkBtn.Content = Loc.ClearApk;
        TitleStep2.Text = Loc.Profile;
        LabelProfile.Text = Loc.Profile;
        ProtectSoBox.Content = Loc.ProtectSo;
        LabelSoMode.Text = Loc.SoMode;
        LabelSoBudget.Text = Loc.SoBudget;
        foreach (var item in SoBudgetBox.Items)
        {
            if (item is ComboBoxItem { Tag: "default" } def)
            {
                def.Content = Loc.SoBudgetDefault;
                break;
            }
        }
        PaymentAutoVmpBox.Content = Loc.PaymentAutoVmp;
        IndustryAutoVmpBox.Content = Loc.IndustryAutoVmp;
        TitleStep3.Text = Loc.SignCustom;
        SignNoneRadio.Content = Loc.SignNone;
        SignCustomRadio.Content = Loc.SignCustom;
        KeystoreBox.Watermark = Loc.Keystore;
        AliasBox.Watermark = Loc.Alias;
        StorePassBox.Watermark = Loc.StorePass;
        KeyPassBox.Watermark = Loc.KeyPass;
        TitleStep4.Text = Loc.Output;
        ChannelBox.Watermark = Loc.Channel;
        AdvExpander.Header = Loc.Advanced;
        HollowBox.Watermark = Loc.Hollow;
        Vmp1Box.Watermark = Loc.Vmp1;
        TrueVmpBox.Watermark = Loc.TrueVmp;
        ProtectBtn.Content = Loc.Protect;
        CancelBtn.Content = Loc.Cancel;
        OpenDirBtn.Content = Loc.OpenFolder;
        ResetBtn.Content = Loc.Reset;
        LogLabel.Text = Loc.Log;
        RefreshDevBtn.Content = Loc.RefreshDevices;
        if (!_installBusy)
            InstallBtn.Content = Loc.InstallTest;
    }

    private void LoadSignPrefs()
    {
        var data = AppSettings.Load();
        if (!data.SignCustom) return;
        SignCustomRadio.IsChecked = true;
        SignPanel.IsVisible = true;
        KeystoreBox.Text = data.Keystore;
        AliasBox.Text = data.Alias;
        StorePassBox.Text = AppSettings.UnprotectSecret(data.StorePassProtected);
        KeyPassBox.Text = AppSettings.UnprotectSecret(data.KeyPassProtected);
    }

    private void PersistSignPrefs()
    {
        var custom = SignCustomRadio.IsChecked == true;
        AppSettings.Update(d =>
        {
            d.SignCustom = custom;
            if (!custom) return;
            d.Keystore = KeystoreBox.Text?.Trim() ?? "";
            d.Alias = AliasBox.Text?.Trim() ?? "";
            d.StorePassProtected = AppSettings.ProtectSecret(StorePassBox.Text);
            var keyPass = KeyPassBox.Text ?? "";
            d.KeyPassProtected = string.IsNullOrEmpty(keyPass)
                ? ""
                : AppSettings.ProtectSecret(keyPass);
        });
    }

    private void SignMode_Changed(object? sender, RoutedEventArgs e)
    {
        if (SignPanel == null) return;
        SignPanel.IsVisible = SignCustomRadio.IsChecked == true;
    }

    private void ProfileBox_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (ProfileBox == null || IndustryAutoVmpBox == null || SoBudgetBox == null)
            return;
        var industry = string.Equals(ComboTag(ProfileBox, "balanced"), "industry", StringComparison.OrdinalIgnoreCase);
        _applyingPreset = true;
        try
        {
            if (!_userOverrideIndustryAutoVmp)
                IndustryAutoVmpBox.IsChecked = industry;
            if (!_userOverrideSoBudget)
            {
                // default=0; industry → 48:24 (last preset)
                SoBudgetBox.SelectedIndex = industry ? 4 : 0;
            }
        }
        finally
        {
            _applyingPreset = false;
        }
    }

    private void IndustryAutoVmp_Changed(object? sender, RoutedEventArgs e)
    {
        if (_applyingPreset) return;
        _userOverrideIndustryAutoVmp = true;
    }

    private void SoBudget_SelectionChanged(object? sender, SelectionChangedEventArgs e)
    {
        if (_applyingPreset || SoBudgetBox == null) return;
        if (SoBudgetBox.SelectedIndex > 0)
            _userOverrideSoBudget = true;
    }

    private void DropZone_PointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
            _ = PickApkAsync();
    }

    private void DropZone_DragOver(object? sender, DragEventArgs e)
    {
        e.DragEffects = HasApk(e) ? DragDropEffects.Copy : DragDropEffects.None;
        e.Handled = true;
    }

    private void DropZone_Drop(object? sender, DragEventArgs e)
    {
        e.Handled = true;
        var path = FirstApkPath(e);
        if (!string.IsNullOrEmpty(path))
            SetInputApk(path);
    }

    private static bool HasApk(DragEventArgs e) => FirstApkPath(e) != null;

    private static string? FirstApkPath(DragEventArgs e)
    {
        try
        {
            // Avalonia 11: IDataObject file list
            if (e.Data.Contains(DataFormats.Files))
            {
                var files = e.Data.GetFiles();
                if (files == null) return null;
                foreach (var f in files)
                {
                    var path = f.TryGetLocalPath();
                    if (!string.IsNullOrEmpty(path)
                        && path.EndsWith(".apk", StringComparison.OrdinalIgnoreCase)
                        && File.Exists(path))
                        return path;
                }
            }
        }
        catch
        {
            // ignore
        }
        return null;
    }

    private async void PickApk_Click(object? sender, RoutedEventArgs e) => await PickApkAsync();

    private async Task PickApkAsync()
    {
        var top = TopLevel.GetTopLevel(this);
        if (top == null) return;
        var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = Loc.SelectApk,
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("APK") { Patterns = new[] { "*.apk" } }
            }
        });
        if (files.Count == 0) return;
        var path = files[0].TryGetLocalPath();
        if (!string.IsNullOrEmpty(path))
            SetInputApk(path);
    }

    private void ClearApk_Click(object? sender, RoutedEventArgs e)
    {
        _inputApk = null;
        ApkNameText.Text = "";
        ApkMetaText.Text = "";
        OutputBox.Text = "";
        ClearApkBtn.IsVisible = false;
        DonePanel.IsVisible = false;
        _phase = Phase.Idle;
        UpdateChrome();
    }

    private void SetInputApk(string path)
    {
        _inputApk = path;
        ApkNameText.Text = Path.GetFileName(path);
        ClearApkBtn.IsVisible = true;
        try
        {
            ApkMetaText.Text = HistoryStore.FormatBytes(new FileInfo(path).Length);
        }
        catch
        {
            ApkMetaText.Text = "";
        }

        var dir = Path.GetDirectoryName(path) ?? "";
        OutputBox.Text = Path.Combine(dir, Path.GetFileNameWithoutExtension(path) + "-protected.apk");
        DonePanel.IsVisible = false;
        _phase = Phase.Ready;
        UpdateChrome();
    }

    private async void BrowseKeystore_Click(object? sender, RoutedEventArgs e)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top == null) return;
        var files = await top.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = Loc.Keystore,
            AllowMultiple = false,
            FileTypeFilter = new[]
            {
                new FilePickerFileType("Keystore")
                {
                    Patterns = new[] { "*.jks", "*.keystore", "*.p12", "*.pfx" }
                }
            }
        });
        if (files.Count == 0) return;
        var path = files[0].TryGetLocalPath();
        if (!string.IsNullOrEmpty(path))
            KeystoreBox.Text = path;
    }

    private async void BrowseOutput_Click(object? sender, RoutedEventArgs e)
    {
        var top = TopLevel.GetTopLevel(this);
        if (top == null) return;
        var file = await top.StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = Loc.Output,
            SuggestedFileName = Path.GetFileName(OutputBox.Text) ?? "protected.apk",
            FileTypeChoices = new[]
            {
                new FilePickerFileType("APK") { Patterns = new[] { "*.apk" } }
            }
        });
        var path = file?.TryGetLocalPath();
        if (!string.IsNullOrEmpty(path))
            OutputBox.Text = path;
    }

    private async void Protect_Click(object? sender, RoutedEventArgs e)
    {
        if (_paths == null)
        {
            await ShowMessageAsync(Loc.EngineMissingDetail);
            return;
        }
        if (string.IsNullOrEmpty(_inputApk) || _phase == Phase.Running)
        {
            if (string.IsNullOrEmpty(_inputApk))
                await ShowMessageAsync(Loc.NeedApk);
            return;
        }

        var paths = _paths;
        var signCustom = SignCustomRadio.IsChecked == true;
        if (signCustom)
        {
            if (string.IsNullOrWhiteSpace(KeystoreBox.Text) || string.IsNullOrWhiteSpace(AliasBox.Text)
                || string.IsNullOrEmpty(StorePassBox.Text))
            {
                await ShowMessageAsync(Loc.NeedSign);
                return;
            }
            ProtectBtn.IsEnabled = false;
            MacKeystoreProbe.Result probe;
            try
            {
                probe = await MacKeystoreProbe.ProbeAsync(
                    paths, KeystoreBox.Text.Trim(), StorePassBox.Text!, AliasBox.Text.Trim())
                    .ConfigureAwait(true);
            }
            finally
            {
                UpdateChrome();
            }
            if (!probe.Ok)
            {
                await ShowMessageAsync(probe.Error ?? Loc.NeedSign);
                return;
            }
        }

        var output = OutputBox.Text?.Trim() ?? "";
        if (string.IsNullOrEmpty(output))
        {
            await ShowMessageAsync(Loc.NeedOutput);
            return;
        }

        var channel = ChannelBox.Text?.Trim() ?? "";
        if (!string.IsNullOrEmpty(channel) && !signCustom)
        {
            await ShowMessageAsync(Loc.ChannelNeedSign);
            return;
        }

        _phase = Phase.Running;
        _lastPackageName = null;
        DonePanel.IsVisible = false;
        PhaseTitle.Text = Loc.Running;
        ProgressBar.Value = 0;
        PercentText.Text = "0%";
        ClearLogUi();
        BeginJobLog(Path.GetFileName(_inputApk) ?? "apk");
        UpdateChrome();
        EnqueueLog("Start: " + Path.GetFileName(_inputApk));

        var soBudget = ResolveSoBudgetPreset();
        var job = new ProtectJobRequest
        {
            InputApk = _inputApk,
            OutputApk = output,
            Profile = ComboTag(ProfileBox, "balanced"),
            ProtectSo = ProtectSoBox.IsChecked == true,
            ProtectSoMode = ComboTag(SoModeBox, "safe"),
            PaymentAutoVmp = PaymentAutoVmpBox.IsChecked == true,
            IndustryAutoVmp = IndustryAutoVmpBox.IsChecked == true,
            ProtectSoBudgetMb = soBudget.BudgetMb,
            ProtectSoMaxFileMb = soBudget.MaxFileMb,
            EncryptAssets = false,
            EnableResProtect = false,
            DetectProxy = false,
            Channel = string.IsNullOrWhiteSpace(channel) ? null : channel,
            HollowPrefixes = HollowBox.Text,
            VmpPrefixes = Vmp1Box.Text,
            TrueVmpPrefixes = TrueVmpBox.Text,
        };
        if (signCustom)
        {
            job.Keystore = KeystoreBox.Text!.Trim();
            job.Alias = AliasBox.Text!.Trim();
            job.StorePass = StorePassBox.Text;
            job.KeyPass = string.IsNullOrEmpty(KeyPassBox.Text) ? StorePassBox.Text : KeyPassBox.Text;
        }

        _cts = new CancellationTokenSource();
        _runner = new EngineRunner();
        _runner.Progress += OnProgress;
        _runner.RawLog += EnqueueLog;
        _lastSizeReport = null;
        _jobWatch.Restart();
        var startedAt = DateTime.Now;

        try
        {
            var code = await _runner.RunAsync(paths, job, _cts.Token).ConfigureAwait(true);
            _jobWatch.Stop();
            FlushLogUi(force: true);
            if (code == 0)
            {
                PersistSignPrefs();
                _phase = Phase.Done;
                PhaseTitle.Text = Loc.Done;
                ProgressBar.Value = 100;
                PercentText.Text = "100%";
                _lastOutputApk = output;
                FinishJobLog(output);
                SaveHistory(job, startedAt, 0, null);
                await ShowDonePanelAsync(output).ConfigureAwait(true);
            }
            else
            {
                _phase = Phase.Error;
                PhaseTitle.Text = Loc.Failed + $" ({code})";
                FinishJobLog(output);
                SaveHistory(job, startedAt, code, "exit " + code);
            }
        }
        catch (OperationCanceledException)
        {
            _jobWatch.Stop();
            FlushLogUi(force: true);
            _phase = Phase.Ready;
            PhaseTitle.Text = Loc.Cancelled;
            FinishJobLog(output);
        }
        catch (Exception ex)
        {
            _jobWatch.Stop();
            FlushLogUi(force: true);
            _phase = Phase.Error;
            PhaseTitle.Text = Loc.Failed;
            EnqueueLog(ex.Message);
            FlushLogUi(force: true);
            FinishJobLog(output);
            SaveHistory(job, startedAt, -1, ex.Message);
        }
        finally
        {
            if (_runner != null)
            {
                _runner.Progress -= OnProgress;
                _runner.RawLog -= EnqueueLog;
                await _runner.DisposeAsync();
                _runner = null;
            }
            _cts?.Dispose();
            _cts = null;
            UpdateChrome();
        }
    }

    private void Cancel_Click(object? sender, RoutedEventArgs e) => _cts?.Cancel();

    private void OpenDir_Click(object? sender, RoutedEventArgs e)
    {
        if (!string.IsNullOrEmpty(_lastOutputApk))
            ShellReveal.Reveal(_lastOutputApk);
    }

    private void Reset_Click(object? sender, RoutedEventArgs e)
    {
        DonePanel.IsVisible = false;
        _phase = string.IsNullOrEmpty(_inputApk) ? Phase.Idle : Phase.Ready;
        PhaseTitle.Text = "—";
        ProgressBar.Value = 0;
        UpdateChrome();
    }

    private async Task ShowDonePanelAsync(string outputApk)
    {
        DoneFileText.Text = Path.GetFileName(outputApk);
        DonePanel.IsVisible = true;
        DeviceBox.IsVisible = false;
        InstallBtn.IsVisible = false;
        RefreshDevBtn.IsVisible = false;
        await RefreshDeviceListAsync().ConfigureAwait(true);
    }

    private async void RefreshDevices_Click(object? sender, RoutedEventArgs e) =>
        await RefreshDeviceListAsync();

    private async Task RefreshDeviceListAsync()
    {
        RefreshDevBtn.IsVisible = true;
        try
        {
            var devices = await AdbService.ListDevicesAsync().ConfigureAwait(true);
            if (devices.Count == 0)
            {
                DeviceBox.ItemsSource = null;
                DeviceBox.IsVisible = false;
                InstallBtn.IsVisible = false;
                return;
            }
            DeviceBox.ItemsSource = devices.ToList();
            DeviceBox.SelectedIndex = 0;
            DeviceBox.IsVisible = true;
            InstallBtn.IsVisible = true;
            InstallBtn.Content = Loc.InstallTest;
        }
        catch (Exception ex)
        {
            EnqueueLog("[adb] " + ex.Message);
            FlushLogUi(force: true);
        }
    }

    private async void InstallTest_Click(object? sender, RoutedEventArgs e)
    {
        if (_installBusy) return;
        if (DeviceBox.SelectedItem is not AdbService.Device device)
        {
            await ShowMessageAsync(Loc.NoDevice);
            return;
        }
        var apk = _lastOutputApk;
        if (string.IsNullOrWhiteSpace(apk) || !File.Exists(apk))
        {
            await ShowMessageAsync(string.Format(Loc.ApkMissing, apk ?? ""));
            return;
        }
        if (AdbService.FindAdb() == null)
        {
            await ShowMessageAsync(Loc.AdbMissing);
            return;
        }

        _installBusy = true;
        InstallBtn.Content = Loc.Installing;
        InstallBtn.IsEnabled = false;
        EnqueueLog($"[adb] install → {device.DisplayName}");
        FlushLogUi(force: true);
        try
        {
            var result = await AdbService.InstallAndLaunchAsync(
                device.Serial, apk, _lastPackageName).ConfigureAwait(true);
            EnqueueLog("[adb] " + result.Message);
            FlushLogUi(force: true);
            if (result.Ok)
            {
                if (result.Launched)
                    await ShowMessageAsync(string.Format(Loc.InstallOk, device.DisplayName));
                else
                    await ShowMessageAsync(string.Format(Loc.InstallOkNoLaunch, device.DisplayName, result.Message));
            }
            else
            {
                await ShowMessageAsync(string.Format(Loc.InstallFail, result.Message));
            }
        }
        catch (Exception ex)
        {
            EnqueueLog("[adb] " + ex.Message);
            FlushLogUi(force: true);
            await ShowMessageAsync(string.Format(Loc.InstallFail, ex.Message));
        }
        finally
        {
            _installBusy = false;
            InstallBtn.IsEnabled = true;
            InstallBtn.Content = Loc.InstallTest;
        }
    }

    private void OnProgress(EngineProgressEvent evt)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (evt.Percent is int p)
            {
                ProgressBar.Value = p;
                PercentText.Text = p + "%";
            }
            if (!string.IsNullOrEmpty(evt.Message))
                EnqueueLog($"[{evt.Type}] {evt.Message}");
            if (!string.IsNullOrEmpty(evt.SizeReport))
                _lastSizeReport = evt.SizeReport;
            if (evt.Type == "phase" && !string.IsNullOrEmpty(evt.Id))
                PhaseTitle.Text = evt.Message ?? evt.Id;
            if (!string.IsNullOrEmpty(evt.Message))
            {
                var pkg = AdbService.TryParsePackageFromEngineLog(evt.Message);
                if (!string.IsNullOrEmpty(pkg))
                    _lastPackageName = pkg;
            }
        });
    }

    private void EnqueueLog(string line)
    {
        var stamped = DateTime.Now.ToString("HH:mm:ss") + "  " + line;
        _logQueue.Enqueue(stamped);
        lock (_logUiGate)
        {
            _logWriter?.Append(stamped);
        }
        EnsureLogFlushTimer();
    }

    private void EnsureLogFlushTimer()
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (_logFlushTimer != null) return;
            _logFlushTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(120) };
            _logFlushTimer.Tick += (_, _) => FlushLogUi(force: false);
            _logFlushTimer.Start();
        });
    }

    private void FlushLogUi(bool force)
    {
        if (_logQueue.IsEmpty && !force) return;
        lock (_logUiGate)
        {
            while (_logQueue.TryDequeue(out var line))
            {
                if (_logUiBuffer.Length > 0)
                    _logUiBuffer.AppendLine();
                _logUiBuffer.Append(line);
            }
            // Cap UI buffer to avoid multi-MB TextBox freezes
            const int maxChars = 400_000;
            if (_logUiBuffer.Length > maxChars)
                _logUiBuffer.Remove(0, _logUiBuffer.Length - maxChars);
            LogBox.Text = _logUiBuffer.ToString();
        }
    }

    private void ClearLogUi()
    {
        while (_logQueue.TryDequeue(out _)) { }
        lock (_logUiGate)
        {
            _logUiBuffer.Clear();
            LogBox.Text = "";
        }
    }

    private void BeginJobLog(string inputName)
    {
        lock (_logUiGate)
        {
            _logWriter?.Dispose();
            _logWriter = new ProtectLogWriter(inputName);
            _lastProtectLog = _logWriter.LogPath;
        }
    }

    private void FinishJobLog(string? output)
    {
        FlushLogUi(force: true);
        lock (_logUiGate)
        {
            if (_logWriter == null) return;
            if (!string.IsNullOrEmpty(output))
                _logWriter.MirrorBesideOutput(output);
            _logWriter.Dispose();
            _logWriter = null;
        }
    }

    private void SaveHistory(ProtectJobRequest job, DateTime startedAt, int exitCode, string? error)
    {
        long inBytes = 0, outBytes = 0;
        try { if (File.Exists(job.InputApk)) inBytes = new FileInfo(job.InputApk).Length; } catch { /* ignore */ }
        try { if (File.Exists(job.OutputApk)) outBytes = new FileInfo(job.OutputApk).Length; } catch { /* ignore */ }

        var sizeReport = _lastSizeReport;
        if (string.IsNullOrWhiteSpace(sizeReport) || !File.Exists(sizeReport))
        {
            var outDir = Path.GetDirectoryName(job.OutputApk) ?? "";
            var baseName = Path.GetFileNameWithoutExtension(job.OutputApk) + "-size_report.json";
            var inLog = Path.Combine(outDir, "Log", baseName);
            if (File.Exists(inLog)) sizeReport = inLog;
            else
            {
                var beside = Path.Combine(outDir, baseName);
                if (File.Exists(beside)) sizeReport = beside;
            }
        }

        var jobId = HistoryStore.NewId();
        sizeReport = SnapshotSizeReport(jobId, sizeReport);

        HistoryStore.Add(new HistoryRecord
        {
            Id = jobId,
            Status = exitCode == 0 ? "done" : "failed",
            InputName = Path.GetFileName(job.InputApk),
            InputPath = job.InputApk,
            OutputPath = job.OutputApk,
            Profile = job.Profile,
            ProtectSo = job.ProtectSo,
            ProtectSoMode = job.ProtectSoMode,
            PaymentAutoVmp = job.PaymentAutoVmp,
            IndustryAutoVmp = job.IndustryAutoVmp,
            ProtectSoBudgetMb = job.ProtectSoBudgetMb,
            ProtectSoMaxFileMb = job.ProtectSoMaxFileMb,
            EncryptAssets = job.EncryptAssets,
            EnableResProtect = job.EnableResProtect,
            DetectProxy = job.DetectProxy,
            Channel = job.Channel,
            Signed = !string.IsNullOrEmpty(job.Keystore),
            StartedAt = startedAt.ToString("yyyy-MM-dd HH:mm:ss"),
            FinishedAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
            DurationMs = _jobWatch.ElapsedMilliseconds,
            InputBytes = inBytes,
            OutputBytes = outBytes,
            SizeReport = sizeReport,
            ProtectLog = _lastProtectLog,
            Error = error,
            ExitCode = exitCode
        });
    }

    private static string? SnapshotSizeReport(string jobId, string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return path;
        try
        {
            var dir = Path.Combine(AppDataPaths.Root, "reports");
            Directory.CreateDirectory(dir);
            var dest = Path.Combine(dir, jobId + "-size_report.json");
            File.Copy(path, dest, overwrite: true);
            return dest;
        }
        catch
        {
            return path;
        }
    }

    private (double? BudgetMb, double? MaxFileMb) ResolveSoBudgetPreset()
    {
        var tag = ComboTag(SoBudgetBox, "default");
        if (string.IsNullOrWhiteSpace(tag)
            || string.Equals(tag, "default", StringComparison.OrdinalIgnoreCase))
            return (null, null);
        var parts = tag.Split(':', 2);
        if (parts.Length != 2) return (null, null);
        if (!double.TryParse(parts[0], System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var budget)
            || !double.TryParse(parts[1], System.Globalization.NumberStyles.Float,
                System.Globalization.CultureInfo.InvariantCulture, out var maxFile))
            return (null, null);
        if (budget <= 0 || maxFile <= 0) return (null, null);
        return (budget, maxFile);
    }

    private void UpdateChrome()
    {
        var hasApk = !string.IsNullOrEmpty(_inputApk);
        ProtectBtn.IsEnabled = (_phase is Phase.Ready or Phase.Error) && hasApk;
        ProtectBtn.IsVisible = _phase is not Phase.Done;
        CancelBtn.IsVisible = _phase == Phase.Running;
        OpenDirBtn.IsVisible = _phase == Phase.Done;
        ResetBtn.IsVisible = _phase == Phase.Done;
        if (_phase == Phase.Running)
            ProtectBtn.IsEnabled = false;
    }

    private static string ComboTag(ComboBox box, string fallback)
    {
        if (box.SelectedItem is ComboBoxItem { Tag: string tag } && !string.IsNullOrEmpty(tag))
            return tag;
        return fallback;
    }

    private Task ShowMessageAsync(string message) =>
        UiMessage.ShowOkAsync(TopLevel.GetTopLevel(this) as Window, message);
}

