using SecCheck.Scanning;

namespace SecCheck.Rules.Auth;

internal enum Access
{
    RequiresLogin,

    /// <summary>Marked with [AllowAnonymous], so somebody decided it.</summary>
    Public,

    /// <summary>Open to everyone, and nothing shows that this is on purpose.</summary>
    Undecided,

    /// <summary>There is an [Authorize], but [AllowAnonymous] on the class or its base class wins.</summary>
    AuthorizeIgnored,

    /// <summary>Depends on code that the scan cannot see. Reported as a limit, not as a finding.</summary>
    Unknown
}

/// <param name="Template">The route on the method itself, without the route of the controller.</param>
/// <param name="HasCommentedAuthorize">An [Authorize] was there once, and is now a comment.</param>
internal sealed record Endpoint(
    CSharpFile File, int Line, string Verb, string Template, string Controller, string Method,
    Access Access, bool HasCommentedAuthorize)
{
    /// <summary>The last fixed part of the route: "status" for "{id:guid}/status".</summary>
    public string LastSegment =>
        Template.Split('/').LastOrDefault(part => part.Length > 0 && !part.Contains('{') && !part.Contains('[')) ?? "";

    public string FullName => $"{Controller}.{Method}";

    public string Description => $"{Verb} {(Template.Length > 0 ? $"\"{Template}\" " : "")}({FullName})";
}
