using SecCheck.Rules;
using SecCheck.Rules.Auth;

namespace SecCheck.Tests.Rules;

public sealed class AuthSetupRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("var p = new TokenValidationParameters { ValidateAudience = false };", Severity.High)]
    [InlineData("p.ValidateLifetime = false;", Severity.High)]
    [InlineData("o.RequireHttpsMetadata = false;", Severity.Medium)]
    [InlineData("if (env.IsDevelopment()) { o.RequireHttpsMetadata = false; }", Severity.Low)]
    [InlineData("if (!env.IsDevelopment()) { o.RequireHttpsMetadata = false; }", Severity.Medium)]
    [InlineData("p.SignatureValidator = (token, _) => new JsonWebToken(token);", Severity.High)]
    public void Weak_jwt_validation_is_found(string statement, Severity expected) =>
        Assert.Equal(expected, Assert.Single(Scan(statement, new JwtValidationRule())).Severity);

    [Theory]
    [InlineData("var p = new TokenValidationParameters { ValidIssuer = jwt.Issuer };")]
    [InlineData("p.ValidateAudience = true;")]
    [InlineData("p.ValidateIssuerSigningKey = false;")]
    [InlineData("o.RequireHttpsMetadata = !env.IsDevelopment();")]
    [InlineData("// p.ValidateAudience = false;")]
    public void Safe_jwt_validation_is_not_reported(string statement) =>
        Assert.Empty(Scan(statement, new JwtValidationRule()));

    [Fact]
    public void Reading_an_expired_token_for_a_refresh_is_low()
    {
        _folder.With("App/T.cs", "class T { void GetPrincipalFromExpiredToken() { p.ValidateLifetime = false; } }");

        Assert.Equal(Severity.Low, Assert.Single(_folder.Scan(new JwtValidationRule()).Findings).Severity);
    }

    [Theory]
    [InlineData("o.AddPolicy(\"a\", p => p.AllowAnyOrigin().AllowAnyHeader());", Severity.Medium)]
    [InlineData("o.AddPolicy(\"a\", p => p.WithOrigins(\"*\"));", Severity.Medium)]
    [InlineData("o.AddPolicy(\"a\", p => p.SetIsOriginAllowed(_ => true).AllowCredentials());", Severity.High)]
    [InlineData("o.AddPolicy(\"a\", p => { p.SetIsOriginAllowed(x => { return true; }); p.AllowCredentials(); });", Severity.High)]
    [InlineData("o.AddPolicy(\"a\", p => p.AllowAnyOrigin()); o.AddPolicy(\"b\", p => p.WithOrigins(x).AllowCredentials());", Severity.Medium)]
    [InlineData("if (app.Environment.IsDevelopment()) app.UseCors(p => p.AllowAnyOrigin());", Severity.Low)]
    public void Open_cors_is_found(string statement, Severity expected) =>
        Assert.Equal(expected, Assert.Single(Scan(statement, new OpenCorsRule())).Severity);

    [Theory]
    [InlineData("o.AddPolicy(\"a\", p => p.WithOrigins(\"https://example.com\").AllowCredentials());")]
    [InlineData("o.AddPolicy(\"a\", p => p.SetIsOriginAllowed(origin => allowed.Contains(origin)));")]
    [InlineData("o.AddPolicy(\"a\", p => p.AllowAnyHeader().AllowAnyMethod());")]
    public void Limited_cors_is_not_reported(string statement) => Assert.Empty(Scan(statement, new OpenCorsRule()));

    private IReadOnlyList<Finding> Scan(string statement, IRule rule) =>
        _folder.With("App/Setup.cs", "class Setup { void Add() { " + statement + "\n } }").Scan(rule).Findings;
}
