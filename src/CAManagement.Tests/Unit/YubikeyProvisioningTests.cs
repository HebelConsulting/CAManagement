using System.Text;
using CAManagement.Cli.Commands;
using CAManagement.X509;

namespace CAManagement.Tests.Unit;

/// <summary>
/// Offline-signing provisioning (core ADR 1230, issue #3090): a signing-only key in PIV slot 9C, never the
/// decryption slot 9D and never the PIV Authentication slot 9A.
/// </summary>
public sealed class YubikeyProvisioningTests
{
    [Theory]
    [InlineData(null, YubikeyProvisionPurpose.Decryption)]
    [InlineData("", YubikeyProvisionPurpose.Decryption)]
    [InlineData("decryption", YubikeyProvisionPurpose.Decryption)]
    [InlineData("key-management", YubikeyProvisionPurpose.Decryption)]
    [InlineData("offline-signing", YubikeyProvisionPurpose.OfflineSigning)]
    [InlineData("OFFLINE-SIGNING", YubikeyProvisionPurpose.OfflineSigning)]
    [InlineData("offlineSigning", YubikeyProvisionPurpose.OfflineSigning)]
    public void Purpose_parses_the_documented_spellings(string? value, YubikeyProvisionPurpose expected)
    {
        Assert.True(YubikeyProvisioning.TryParsePurpose(value, out var purpose));
        Assert.Equal(expected, purpose);
    }

    [Theory]
    [InlineData("reader")]
    [InlineData("signing-only")]
    [InlineData("decrypt")]
    public void An_unknown_purpose_is_refused(string value) =>
        Assert.False(YubikeyProvisioning.TryParsePurpose(value, out _));

    [Fact]
    public void Offline_signing_selects_the_signing_profile_and_slot_9c()
    {
        var purpose = YubikeyProvisionPurpose.OfflineSigning;

        Assert.Equal(CertificateProfile.Signing, YubikeyProvisioning.ProfileOf(purpose));
        Assert.Equal("9c", YubikeyProvisioning.DefaultSlot(purpose));
        Assert.Equal("9c", YubikeyProvisioning.SlotFor(purpose, null));

        // The signing profile is DigitalSignature-only with no EKU — what the core's offline-signing policy admits.
        var usage = CertificatePurpose.For(YubikeyProvisioning.ProfileOf(purpose), Oids.EcPublicKey);
        Assert.Equal(KeyUsages.DigitalSignature, usage.KeyUsage);
        Assert.Empty(usage.ExtendedKeyUsages);
    }

    [Fact]
    public void Decryption_keeps_the_key_management_profile_and_slot_9d()
    {
        var purpose = YubikeyProvisionPurpose.Decryption;

        Assert.Equal(CertificateProfile.KeyManagement, YubikeyProvisioning.ProfileOf(purpose));
        Assert.Equal("9d", YubikeyProvisioning.SlotFor(purpose, null));
        Assert.Equal("9d", YubikeyProvisioning.SlotFor(purpose, " 9D "));
    }

    [Theory]
    [InlineData("9a")]
    [InlineData("9d")]
    [InlineData("9e")]
    public void Offline_signing_refuses_every_slot_but_9c(string slot)
    {
        var refusal = YubikeyProvisioning.SlotRefusal(YubikeyProvisionPurpose.OfflineSigning, slot);

        Assert.NotNull(refusal);
        Assert.Contains("9c", refusal);
        if (slot == "9a")
        {
            Assert.Contains("Authentication", refusal);
        }
    }

    [Theory]
    [InlineData("eccp256")]
    [InlineData("ECCP384")]
    [InlineData("rsa2048")]
    [InlineData("rsa3072")]
    [InlineData("rsa4096")]
    public void Offline_signing_accepts_signing_capable_algorithms(string algorithm) =>
        Assert.Null(YubikeyProvisioning.AlgorithmRefusal(YubikeyProvisionPurpose.OfflineSigning, algorithm));

    [Theory]
    [InlineData("eccp521")]
    [InlineData("ed25519")]
    [InlineData("x25519")]
    [InlineData("rsa1024")]
    public void Offline_signing_refuses_algorithms_the_core_will_not_sign_with(string algorithm) =>
        Assert.NotNull(YubikeyProvisioning.AlgorithmRefusal(YubikeyProvisionPurpose.OfflineSigning, algorithm));

    [Fact]
    public void The_holder_name_becomes_the_subject_common_name()
    {
        var settings = Settings(holderName: "Florian Hebel");

        Assert.Equal("Florian Hebel", YubikeyProvisionCommand.SubjectCommonName(settings));
        Assert.Equal("anna@example.test", YubikeyProvisionCommand.SubjectCommonName(Settings()));
    }

    [Fact]
    public void The_subject_alternative_name_carries_the_holder_email_for_modern_readers()
    {
        var san = Assert.Single(YubikeyProvisionCommand.SubjectAlternativeNamesFor(
            "florian.hebel@hebel.dev", [], []));

        Assert.Equal(Oids.SubjectAlternativeName, san.Oid);
        Assert.Contains("florian.hebel@hebel.dev", Encoding.ASCII.GetString(san.Value), StringComparison.Ordinal);
    }

    [Fact]
    public void The_subject_alternative_name_carries_the_holder_and_every_additional_san_email_once()
    {
        var san = Assert.Single(YubikeyProvisionCommand.SubjectAlternativeNamesFor(
            "florian.hebel@hebel.dev",
            ["florian.hebel@hebel.it", "florian@get.alcifra.com", "FLORIAN.HEBEL@HEBEL.DEV"],
            []));

        var raw = Encoding.ASCII.GetString(san.Value);
        Assert.Equal(1, raw.Split("florian.hebel@hebel.dev", StringSplitOptions.None).Length - 1);
        Assert.Contains("florian.hebel@hebel.it", raw, StringComparison.Ordinal);
        Assert.Contains("florian@get.alcifra.com", raw, StringComparison.Ordinal);
        Assert.Equal(0, raw.Split("FLORIAN.HEBEL@HEBEL.DEV", StringSplitOptions.None).Length - 1);
    }

    [Fact]
    public void Settings_refuse_a_san_email_that_is_not_an_address()
    {
        var result = Settings(sanEmails: ["not-an-address"]).Validate();

        Assert.False(result.Successful);
        Assert.Contains("--san-email", result.Message);
    }

    [Fact]
    public void Settings_refuse_an_offline_signing_certificate_in_slot_9a()
    {
        var result = Settings(purpose: "offline-signing", cardSlot: "9a").Validate();

        Assert.False(result.Successful);
        Assert.Contains("9c", result.Message);
    }

    [Fact]
    public void Settings_accept_offline_signing_without_an_explicit_slot()
    {
        Assert.True(Settings(purpose: "offline-signing").Validate().Successful);
    }

    [Fact]
    public void Settings_accept_a_manifest_for_an_offline_signing_certificate()
    {
        // The manifest records the row with purpose "offline-signing"; the reader bulk import skips it rather
        // than enrolling a signing key as a reader certificate.
        Assert.True(Settings(purpose: "offline-signing", manifest: "enrolments.json").Validate().Successful);
    }

    [Fact]
    public void Settings_refuse_a_non_signing_algorithm_for_offline_signing()
    {
        var result = Settings(purpose: "offline-signing", algorithm: "x25519").Validate();

        Assert.False(result.Successful);
        Assert.Contains("signing-capable", result.Message);
    }

    [Fact]
    public void Settings_keep_the_old_defaults_for_decryption()
    {
        var settings = Settings();
        Assert.True(settings.Validate().Successful);
        Assert.True(YubikeyProvisioning.TryParsePurpose(settings.Purpose, out var purpose));
        Assert.Equal(YubikeyProvisionPurpose.Decryption, purpose);
        Assert.Null(settings.CardSlot);
        Assert.Equal("ECCP256", settings.Algorithm);
    }

    private static YubikeyProvisionCommand.Settings Settings(
        string purpose = "decryption", string? cardSlot = null, string? manifest = null, string algorithm = "ECCP256",
        string? holderName = null, string[]? sanEmails = null) =>
        new()
        {
            Holder = "anna@example.test",
            HolderName = holderName,
            SanEmails = sanEmails ?? [],
            CaLabel = "ca-token",
            CaCert = "ca.crt",
            Pin = "1234",
            Purpose = purpose,
            CardSlot = cardSlot,
            Manifest = manifest,
            Algorithm = algorithm,
        };
}
