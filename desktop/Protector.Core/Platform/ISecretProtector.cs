namespace Protector.Core;

/// <summary>
/// Protects secrets at rest (e.g. keystore passwords in settings.json).
/// Windows UI registers a DPAPI implementation; other hosts may use a different store.
/// </summary>
public interface ISecretProtector
{
    string Protect(string plaintext);
    string Unprotect(string protectedBlob);
}

/// <summary>
/// Holds the process-wide <see cref="ISecretProtector"/>. Host apps must set
/// <see cref="Current"/> at startup before reading/writing protected settings.
/// </summary>
public static class SecretProtection
{
    public static ISecretProtector Current { get; set; } = NoopSecretProtector.Instance;
}

/// <summary>Fallback that does not encrypt (should not be used on Windows desktop).</summary>
public sealed class NoopSecretProtector : ISecretProtector
{
    public static NoopSecretProtector Instance { get; } = new();

    public string Protect(string plaintext) => plaintext ?? "";

    public string Unprotect(string protectedBlob) => protectedBlob ?? "";
}
