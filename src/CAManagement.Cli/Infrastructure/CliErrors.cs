using Alcifra;
using Spectre.Console.Cli;

namespace CAManagement.Cli.Infrastructure;

/// <summary>
/// The one failure-to-exit-code mapping (core ADRs 1130/1137): every scenario its own number, so a script driving
/// <c>caconsole</c> can tell a wrong command line (2) from an unreachable service (3), a failed operation whose reason
/// was written (4) and a bug (5).
/// </summary>
/// <remarks>
/// Spectre routes every exception through the command app's ONE <c>SetExceptionHandler</c>, which returns
/// <see cref="CodeFor"/>'s answer — the tool's single top-level handler. <see cref="CommandParseException"/> is
/// Spectre's own "the command line was wrong"; <see cref="CommandRuntimeException"/> is a domain failure; token and
/// file errors are failures with their sentence. Pinned by <c>CliExitCodeTests</c>.
/// </remarks>
internal static class CliExit
{
    internal static int CodeFor(Exception exception) => exception.GetBaseException() switch
    {
        CommandParseException or ArgumentException or FormatException => ExitCodes.Usage,
        HttpRequestException or System.Net.Sockets.SocketException => ExitCodes.Unreachable,
        CommandRuntimeException or InvalidOperationException or System.Security.Cryptography.CryptographicException
            or IOException or UnauthorizedAccessException => ExitCodes.Failed,
        _ => ExitCodes.Unexpected,
    };
}
