using System.Security.Cryptography;
using System.Text;
using Protector.Core;

namespace Protector.Desktop;

/// <summary>
/// Windows DPAPI (CurrentUser) secret protector — same blob format as before Core extraction.
/// </summary>
public sealed class DpapiSecretProtector : ISecretProtector
{
    public string Protect(string plaintext)
    {
        if (string.IsNullOrEmpty(plaintext)) return "";
        var bytes = Encoding.UTF8.GetBytes(plaintext);
        var enc = ProtectedData.Protect(bytes, optionalEntropy: null, DataProtectionScope.CurrentUser);
        return Convert.ToBase64String(enc);
    }

    public string Unprotect(string protectedBlob)
    {
        if (string.IsNullOrWhiteSpace(protectedBlob)) return "";
        var enc = Convert.FromBase64String(protectedBlob);
        var bytes = ProtectedData.Unprotect(enc, optionalEntropy: null, DataProtectionScope.CurrentUser);
        return Encoding.UTF8.GetString(bytes);
    }
}
