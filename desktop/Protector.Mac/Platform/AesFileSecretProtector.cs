using System.Security.Cryptography;
using System.Text;
using Protector.Core;

namespace Protector.Mac.Platform;

/// <summary>
/// Free, unsigned-distribution friendly secret store: AES-256 key file under app data.
/// Not as strong as platform keychain; adequate for local keystore passwords.
/// </summary>
public sealed class AesFileSecretProtector : ISecretProtector
{
    private readonly byte[] _key;

    public AesFileSecretProtector()
    {
        AppDataPaths.EnsureReady();
        var keyPath = Path.Combine(AppDataPaths.Root, "mac-secret.key");
        if (File.Exists(keyPath))
        {
            _key = File.ReadAllBytes(keyPath);
            if (_key.Length == 32)
                return;
        }

        _key = RandomNumberGenerator.GetBytes(32);
        Directory.CreateDirectory(AppDataPaths.Root);
        File.WriteAllBytes(keyPath, _key);
        try
        {
            if (OperatingSystem.IsMacOS() || OperatingSystem.IsLinux())
            {
                // Best-effort: owner-only (ignore if chmod unavailable).
                File.SetUnixFileMode(keyPath,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
        }
        catch
        {
            // ignore
        }
    }

    public string Protect(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return "";
        var plain = Encoding.UTF8.GetBytes(plaintext);
        var nonce = RandomNumberGenerator.GetBytes(12);
        var cipher = new byte[plain.Length];
        var tag = new byte[16];
        using var aes = new AesGcm(_key);
        aes.Encrypt(nonce, plain, cipher, tag);
        var blob = new byte[nonce.Length + tag.Length + cipher.Length];
        Buffer.BlockCopy(nonce, 0, blob, 0, nonce.Length);
        Buffer.BlockCopy(tag, 0, blob, nonce.Length, tag.Length);
        Buffer.BlockCopy(cipher, 0, blob, nonce.Length + tag.Length, cipher.Length);
        return Convert.ToBase64String(blob);
    }

    public string Unprotect(string protectedBlob)
    {
        if (string.IsNullOrWhiteSpace(protectedBlob)) return "";
        var blob = Convert.FromBase64String(protectedBlob);
        if (blob.Length < 12 + 16) return "";
        var nonce = blob.AsSpan(0, 12);
        var tag = blob.AsSpan(12, 16);
        var cipher = blob.AsSpan(28);
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(_key);
        aes.Decrypt(nonce, cipher, tag, plain);
        return Encoding.UTF8.GetString(plain);
    }
}
