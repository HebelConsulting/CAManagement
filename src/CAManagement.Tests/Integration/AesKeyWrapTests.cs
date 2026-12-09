using CAManagement.Pkcs11;
using CAManagement.Pkcs11.DataStructures;

namespace CAManagement.Tests.Integration;

/// <summary>
/// The symmetric KEK primitive (AlcifraPrivate#2710): AES key wrap over <c>C_Encrypt</c>/<c>C_Decrypt</c> with
/// <c>CKM_AES_KEY_WRAP</c>, the mechanism the PQ at-rest programme's token KEK uses — the token wraps BYTES (a
/// private key's encoding), never a token key object.
/// </summary>
[Collection(SoftHsmCollection.Name)]
public sealed class AesKeyWrapTests(SoftHsmFixture fixture)
{
    private static byte[] Dek() => [.. Enumerable.Range(0, 32).Select(i => (byte)i)];

    [Fact]
    public void SoftHSM_offers_AES_key_wrap()
    {
        using var library = new Pkcs11Library(fixture.CreateOptions());
        using var session = library.OpenSession();

        var info = library.GetMechanismInfo(session.Slot, CK_MECHANISM_TYPE.CKM_AES_KEY_WRAP);

        // SoftHSM implements AES-KW as C_WrapKey/C_UnwrapKey only — C_EncryptInit refuses it (measured).
        Assert.True(info.Flags.HasFlag(CK_MECHANISM_INFO_FLAGS.CKF_WRAP) && info.Flags.HasFlag(CK_MECHANISM_INFO_FLAGS.CKF_UNWRAP),
            $"CKM_AES_KEY_WRAP reported without wrap/unwrap ({info.Flags})");
    }

    [Fact]
    public void A_generated_aes_key_wraps_and_unwraps_bytes()
    {
        using var library = new Pkcs11Library(fixture.CreateOptions());
        using var session = library.OpenSession();
        using var login = session.Login(SoftHsmFixture.UserPin);

        var kek = session.GenerateAesKey($"kek-test-{Guid.NewGuid():N}");

        var wrapped = session.WrapBytes(Dek(), kek);
        Assert.Equal(40, wrapped.Length);   // RFC 3394: plaintext + 8 bytes of integrity

        Assert.Equal(Dek(), session.UnwrapBytes(wrapped, kek));
    }

    [Fact]
    public void The_key_is_sensitive_and_never_extractable()
    {
        using var library = new Pkcs11Library(fixture.CreateOptions());
        using var session = library.OpenSession();
        using var login = session.Login(SoftHsmFixture.UserPin);

        var kek = session.GenerateAesKey($"kek-test-{Guid.NewGuid():N}");

        Assert.Equal([0], session.GetAttributeValue(kek, CK_ATTRIBUTE_TYPE.CKA_EXTRACTABLE));
        Assert.Equal([1], session.GetAttributeValue(kek, CK_ATTRIBUTE_TYPE.CKA_SENSITIVE));
        // The raw value is not even readable on the token: the KEK never leaves it.
        Assert.Throws<Pkcs11Exception>(() => session.GetAttributeValue(kek, CK_ATTRIBUTE_TYPE.CKA_VALUE));
    }
}
