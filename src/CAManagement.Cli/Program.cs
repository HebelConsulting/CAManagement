using CAManagement.Cli.Commands;
using CAManagement.Cli.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Spectre.Console;
using Spectre.Console.Cli;

// All configuration is passed as CLI options with educated defaults (see
// HsmSettings); there is no configuration file.
var app = new CommandApp(new TypeRegistrar(new ServiceCollection()));
app.Configure(config =>
{
    config.SetApplicationName("caconsole");
    config.SetExceptionHandler((exception, _) =>
    {
        AnsiConsole.MarkupLine($"[red]Error:[/] {Markup.Escape(exception.GetBaseException().Message)}");
        // The ONE failure-to-exit-code mapping (core ADRs 1130/1137): every failure of every command passes here.
        return CliExit.CodeFor(exception);
    });

    config.AddCommand<InfoCommand>("info")
        .WithDescription("Load the PKCS#11 module and show token/session info.");
    config.AddCommand<ListSlotsCommand>("list-slots")
        .WithDescription("List slots, tokens and supported mechanisms (like softhsm2-util --show-slots).");
    config.AddCommand<InitTokenCommand>("init-token")
        .WithDescription("Initialize a token (SO PIN + label) and set its user PIN.");
    config.AddCommand<WipeTokenCommand>("wipe-token")
        .WithDescription("Re-initialize a token in place (C_InitToken): destroy every object on it and relabel it.");
    config.AddCommand<SetPinCommand>("set-pin")
        .WithDescription("Change the token user PIN.");
    config.AddCommand<SignCommand>("sign")
        .WithDescription("Sign a file with a token private key (multi-part).");
    config.AddCommand<VerifyCommand>("verify")
        .WithDescription("Verify a file's signature with a token public key (multi-part).");
    config.AddCommand<AsnCommand>("asn")
        .WithDescription("Analyze a certificate, CSR, CRL or key file as an annotated ASN.1 tree.");
    config.AddCommand<InitCaCommand>("init-ca")
        .WithDescription("Generate a CA key pair on the token and write a self-signed root certificate.");
    config.AddCommand<CsrCommand>("csr")
        .WithDescription("Build a PKCS#10 certificate request, signed by a key that stays on the token.");
    config.AddCommand<ImportCertCommand>("import-cert")
        .WithDescription("Store an issued certificate on the token, beside the key it belongs to.");
    config.AddCommand<IssueCommand>("issue")
        .WithDescription("Issue a certificate from a PKCS#10 CSR using the token-resident CA key.");
    config.AddCommand<RevokeCommand>("revoke")
        .WithDescription("Record a certificate revocation in the CA state file.");
    config.AddCommand<GenCrlCommand>("gen-crl")
        .WithDescription("Sign a CRL from the CA state file using the token-resident CA key.");
    config.AddCommand<OcspRespondCommand>("ocsp-respond")
        .WithDescription("Answer OCSP requests (file mode or HTTP) from the CA state file.");

    // A CASCADING branch (owner, 2026-09-30), because there will be other token commands and
    // `caconsole yubikey <verb>` is where a reader will look for them. The branch also hides the mechanism:
    // `provision` drives ykman today and could drive the PIV applet directly later without the caller
    // noticing (#21).
    config.AddBranch("yubikey", yubikey =>
    {
        yubikey.SetDescription("Prepare and inspect a YubiKey's PIV slots.");
        yubikey.AddCommand<YubikeyProvisionCommand>("provision")
            .WithDescription("Generate a key in the Key Management slot, have the card sign a request, "
                + "issue a decryption certificate and import it.");
    });

    config.AddCommand<MobileConfigCommand>("mobileconfig")
        .WithDescription("Build an Apple configuration profile (.mobileconfig) from a PKCS#12 identity and/or root certificates.");
});

return app.Run(args);
