using Alcifra;
using CAManagement.Cli.Infrastructure;
using Spectre.Console.Cli;

namespace CAManagement.Tests;

// The exit status is a script's contract (core ADRs 1130/1137): 0 on success and a DISTINCT number per failure
// scenario. Spectre routes every command's exception through ONE handler that returns CliExit.CodeFor's answer, so
// this pins that classification — including Spectre's own two exceptions: a parse failure is a wrong command line
// (2), a command that failed at run time is a failed operation whose reason was written (4). The vocabulary itself is
// the shared Alcifra.ExitCodes package.
public class CliExitCodeTests
{
    [Fact]
    public void A_wrong_command_line_is_usage()
    {
        // Spectre's constructors are internal; an uninitialised instance is enough — the mapping reads the TYPE.
        Assert.Equal(ExitCodes.Usage, CliExit.CodeFor((CommandParseException)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(CommandParseException))));
        Assert.Equal(ExitCodes.Usage, CliExit.CodeFor(new ArgumentException("--module is required.")));
    }

    [Fact]
    public void An_unreachable_service_is_three() =>
        Assert.Equal(ExitCodes.Unreachable, CliExit.CodeFor(new HttpRequestException("Connection refused")));

    [Fact]
    public void A_failed_operation_whose_reason_was_written_is_four()
    {
        Assert.Equal(ExitCodes.Failed, CliExit.CodeFor((CommandRuntimeException)System.Runtime.CompilerServices.RuntimeHelpers.GetUninitializedObject(typeof(CommandRuntimeException))));
        Assert.Equal(ExitCodes.Failed, CliExit.CodeFor(new System.Security.Cryptography.CryptographicException("bad signature")));
        Assert.Equal(ExitCodes.Failed, CliExit.CodeFor(new IOException("the CA state file cannot be written")));
    }

    [Fact]
    public void Anything_else_is_a_bug() =>
        Assert.Equal(ExitCodes.Unexpected, CliExit.CodeFor(new NullReferenceException()));
}
