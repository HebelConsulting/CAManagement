using CAManagement.X509;

namespace CAManagement.Cli.Commands;

/// <summary>What <c>caconsole yubikey provision</c> is preparing the card's key for.</summary>
public enum YubikeyProvisionPurpose
{
    /// <summary>The Key Management slot (9D) of a reader certificate — receives encrypted content (ADR 0005).</summary>
    Decryption,

    /// <summary>The Digital Signature slot (9C) of a device-bound offline-signing certificate (core ADR 1230).</summary>
    OfflineSigning,
}

/// <summary>
/// The purpose rules of <c>yubikey provision</c>, apart from the card I/O so they are unit-testable without a token.
/// </summary>
/// <remarks>
/// <para>
/// <b>A signing certificate is not a decryption certificate with different words.</b> Its purpose picks the PIV
/// slot, the certificate profile and the key algorithms the core will admit: the core refuses an offline-signing
/// certificate that carries any envelope usage (<c>keyAgreement</c>/<c>keyEncipherment</c>) or an encryption-only
/// EKU, and requires <c>DigitalSignature</c> with no EKU (or a signing EKU). Slot 9A is PIV Authentication —
/// the login slot, whose certificates carry clientAuth — and is never a signing slot for this purpose.
/// </para>
/// <para>
/// <b>A manifest row can now carry its purpose.</b> Reader rows omit <c>purpose</c> (the original shape);
/// offline-signing rows carry <c>"purpose": "offline-signing"</c>. <c>alcifra certificates import</c> enrols
/// reader rows only and skips the others, so the record is complete without mis-enrolling a signing key as a
/// reader; an administrator enrols the signing certificate with <c>alcifra certificates enrol --purpose
/// offline-signing</c> or the desktop's self-enrolment dialog.
/// </para>
/// </remarks>
public static class YubikeyProvisioning
{
    public const string DecryptionSlot = "9d";
    public const string OfflineSigningSlot = "9c";

    private static readonly HashSet<string> SigningAlgorithms = new(StringComparer.OrdinalIgnoreCase)
    {
        "eccp256", "eccp384", "rsa2048", "rsa3072", "rsa4096",
    };

    /// <summary>Parses <c>--purpose</c>: <c>decryption</c> (default) or <c>offline-signing</c>.</summary>
    public static bool TryParsePurpose(string? value, out YubikeyProvisionPurpose purpose)
    {
        switch (value?.Trim().ToLowerInvariant().Replace("_", "-", StringComparison.Ordinal))
        {
            case null or "" or "decryption" or "key-management":
                purpose = YubikeyProvisionPurpose.Decryption;
                return true;
            case "offline-signing" or "offlinesigning" or "signing":
                purpose = YubikeyProvisionPurpose.OfflineSigning;
                return true;
            default:
                purpose = default;
                return false;
        }
    }

    /// <summary>The certificate profile that produces the usage the core admits for <paramref name="purpose"/>.</summary>
    public static CertificateProfile ProfileOf(YubikeyProvisionPurpose purpose) =>
        purpose == YubikeyProvisionPurpose.OfflineSigning
            ? CertificateProfile.Signing
            : CertificateProfile.KeyManagement;

    /// <summary>The slot used when <c>--card-slot</c> is not given: 9C for signing, 9D for decryption.</summary>
    public static string DefaultSlot(YubikeyProvisionPurpose purpose) =>
        purpose == YubikeyProvisionPurpose.OfflineSigning ? OfflineSigningSlot : DecryptionSlot;

    /// <summary>The effective slot, folding the purpose's default in.</summary>
    public static string SlotFor(YubikeyProvisionPurpose purpose, string? cardSlot) =>
        string.IsNullOrWhiteSpace(cardSlot) ? DefaultSlot(purpose) : cardSlot.Trim().ToLowerInvariant();

    /// <summary>Why an explicit slot cannot serve <paramref name="purpose"/>, or null when it can.</summary>
    public static string? SlotRefusal(YubikeyProvisionPurpose purpose, string? cardSlot)
    {
        if (string.IsNullOrWhiteSpace(cardSlot))
        {
            return null;
        }

        var slot = cardSlot.Trim().ToLowerInvariant();
        if (purpose != YubikeyProvisionPurpose.OfflineSigning || slot == OfflineSigningSlot)
        {
            return null;
        }

        return slot == "9a"
            ? "PIV slot 9a is PIV Authentication, not a signing slot: an offline-signing key belongs in slot 9c (Digital Signature)."
            : $"An offline-signing certificate uses PIV slot 9c (Digital Signature); slot {slot} is not one. "
              + "Slot 9a is PIV Authentication and slot 9d is Key Management (decryption).";
    }

    /// <summary>Why <paramref name="algorithm"/> cannot serve <paramref name="purpose"/>, or null when it can.</summary>
    public static string? AlgorithmRefusal(YubikeyProvisionPurpose purpose, string? algorithm)
    {
        if (purpose != YubikeyProvisionPurpose.OfflineSigning)
        {
            return null;
        }

        var chosen = algorithm?.Trim() ?? string.Empty;
        return SigningAlgorithms.Contains(chosen)
            ? null
            : $"An offline-signing key must be signing-capable: ECCP256, ECCP384, RSA2048, RSA3072 or RSA4096 (got '{chosen}').";
    }

    /// <summary>The purpose's CLI spelling, for logs and refusals.</summary>
    public static string NameOf(YubikeyProvisionPurpose purpose) =>
        purpose == YubikeyProvisionPurpose.OfflineSigning ? "offline-signing" : "decryption";
}
