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

/// <param name="Template">
/// The route on the method itself, without the route of the controller. The whole route for a minimal endpoint.
/// </param>
/// <param name="Controller">Empty for a minimal endpoint.</param>
/// <param name="HasCommentedAuthorize">An [Authorize] was there once, and is now a comment.</param>
internal sealed record Endpoint(
    CSharpFile File, int Line, string Verb, string Template, string Controller, string Method,
    Access Access, bool HasCommentedAuthorize)
{
    /// <summary>The last fixed part of the route: "status" for "{id:guid}/status".</summary>
    public string LastSegment =>
        Template.Split('/').LastOrDefault(part => part.Length > 0 && !part.Contains('{') && !part.Contains('[')) ?? "";

    /// <summary>Added with MapGet or similar, and not by a controller.</summary>
    public bool IsMinimal { get; init; }

    /// <summary>MapOpenApi: a list of all endpoints, and not an endpoint of the app itself.</summary>
    public bool IsDescription { get; init; }

    public bool IsDevelopmentOnly { get; init; }

    public string FullName => IsMinimal ? $"{Verb} {Template}" : $"{Controller}.{Method}";

    public string Description =>
        IsMinimal ? FullName : $"{Verb} {(Template.Length > 0 ? $"\"{Template}\" " : "")}({FullName})";
}
