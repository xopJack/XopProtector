using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Protector.Core;

namespace Protector.Mac.Services;

/// <summary>keytool probe with localized errors; call via <see cref="ProbeAsync"/> from UI.</summary>
internal static class MacKeystoreProbe
{
    public sealed class Result
    {
        public bool Ok { get; init; }
        public string? Error { get; init; }
        public List<string> Aliases { get; init; } = new();
    }

    public static Task<Result> ProbeAsync(
        EnginePaths paths, string keystore, string storePass, string? alias = null,
        CancellationToken ct = default) =>
        Task.Run(() => Probe(paths, keystore, storePass, alias, ct), ct);

    public static Result Probe(
        EnginePaths paths, string keystore, string storePass, string? alias = null,
        CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(keystore) || !File.Exists(keystore))
            return new Result { Ok = false, Error = Loc.KsFileMissing };
        if (string.IsNullOrEmpty(storePass))
            return new Result { Ok = false, Error = Loc.KsPassEmpty };

        var keytool = FindKeytool(paths);
        if (keytool == null)
            return new Result { Ok = false, Error = Loc.KsNoKeytool };

        Process? p = null;
        try
        {
            ct.ThrowIfCancellationRequested();
            var psi = new ProcessStartInfo
            {
                FileName = keytool,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            psi.ArgumentList.Add("-list");
            psi.ArgumentList.Add("-keystore");
            psi.ArgumentList.Add(keystore);
            psi.ArgumentList.Add("-storepass");
            psi.ArgumentList.Add(storePass);

            p = Process.Start(psi);
            if (p == null)
                return new Result { Ok = false, Error = Loc.KsStartFailed };

            var stdoutTask = p.StandardOutput.ReadToEndAsync();
            var stderrTask = p.StandardError.ReadToEndAsync();

            // Poll so caller CancellationToken is honored; hard cap ~15s.
            var deadline = Environment.TickCount64 + 15_000;
            while (!p.HasExited)
            {
                if (ct.IsCancellationRequested || Environment.TickCount64 >= deadline)
                {
                    TryKill(p);
                    return new Result { Ok = false, Error = Loc.KsTimeout };
                }
                p.WaitForExit(200);
            }

            Task.WaitAll(new Task[] { stdoutTask, stderrTask }, 2000);
            var text = stdoutTask.Result + "\n" + stderrTask.Result;

            if (p.ExitCode != 0)
            {
                var lower = text.ToLowerInvariant();
                if (lower.Contains("password was incorrect") || lower.Contains("password incorrect")
                    || lower.Contains("密码不正确") || lower.Contains("口令不正确"))
                    return new Result { Ok = false, Error = Loc.KsBadPassword };
                return new Result { Ok = false, Error = Loc.KsOpenFailed };
            }

            var aliases = ParseAliases(text);
            if (!string.IsNullOrWhiteSpace(alias)
                && aliases.Count > 0
                && !aliases.Any(a => string.Equals(a, alias.Trim(), StringComparison.Ordinal)))
            {
                return new Result
                {
                    Ok = false,
                    Error = string.Format(Loc.KsAliasMissing, alias.Trim(), string.Join(", ", aliases)),
                    Aliases = aliases
                };
            }

            return new Result { Ok = true, Aliases = aliases };
        }
        catch (Exception ex)
        {
            TryKill(p);
            return new Result { Ok = false, Error = ex.Message };
        }
        finally
        {
            try { p?.Dispose(); } catch { /* ignore */ }
        }
    }

    private static void TryKill(Process? p)
    {
        try
        {
            if (p is { HasExited: false })
                p.Kill(entireProcessTree: true);
        }
        catch
        {
            // ignore
        }
    }

    private static string? FindKeytool(EnginePaths paths)
    {
        var dir = Path.GetDirectoryName(paths.JavaExe);
        if (string.IsNullOrEmpty(dir)) return null;
        var kt = Path.Combine(dir, "keytool.exe");
        if (File.Exists(kt)) return kt;
        kt = Path.Combine(dir, "keytool");
        return File.Exists(kt) ? kt : null;
    }

    private static List<string> ParseAliases(string text)
    {
        var list = new List<string>();
        foreach (Match m in Regex.Matches(text,
                     @"^([A-Za-z0-9_.\-]+),\s+.+(?:PrivateKeyEntry|SecretKeyEntry|trustedCertEntry)",
                     RegexOptions.Multiline))
        {
            var a = m.Groups[1].Value.Trim();
            if (!string.IsNullOrEmpty(a) && !list.Contains(a, StringComparer.Ordinal))
                list.Add(a);
        }
        return list;
    }
}
