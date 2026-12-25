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

    [Theory]
    [InlineData("env.IsDevelopment()", Severity.Low)]
    [InlineData("(env.IsDevelopment())", Severity.Low)]
    [InlineData("isLocal && env.IsDevelopment()", Severity.Low)]
    [InlineData("env.IsDevelopment() && (isLocal || !isDocker)", Severity.Low)]
    [InlineData("!env.IsDevelopment()", Severity.High)]
    [InlineData("!(env.IsDevelopment())", Severity.High)]
    [InlineData("!(isLocal && env.IsDevelopment())", Severity.High)]
    [InlineData("env.IsDevelopment() == false", Severity.High)]
    [InlineData("env.IsDevelopment() is false", Severity.High)]
    [InlineData("env.IsDevelopment() != true", Severity.High)]
    [InlineData("env.IsDevelopment() || env.IsProduction()", Severity.High)]
    [InlineData("env.IsDevelopment() || env.IsStaging()", Severity.High)]
    [InlineData("isLocal && (env.IsDevelopment() || isDocker)", Severity.High)]
    [InlineData("IsOff(env.IsDevelopment())", Severity.High)]
    public void Only_a_condition_that_needs_development_lowers_a_finding(string condition, Severity expected)
    {
        var finding = Assert.Single(Scan($"if ({condition}) {{ p.ValidateAudience = false; }}", new JwtValidationRule()));

        Assert.Equal(expected, finding.Severity);
    }

    [Fact]
    public void Very_long_condition_does_not_stop_the_scan()
    {
        var condition = string.Join(" && ", Enumerable.Repeat("isLocal", 20_000));

        var finding = Assert.Single(Scan($"if ({condition}) {{ p.ValidateAudience = false; }}", new JwtValidationRule()));

        Assert.Equal(Severity.High, finding.Severity);
    }

    [Fact]
    public void Else_of_a_check_for_development_is_not_low()
    {
        const string code = "if (env.IsDevelopment()) { } else if (isLocal) { p.ValidateAudience = false; }";

        Assert.Equal(Severity.High, Assert.Single(Scan(code, new JwtValidationRule())).Severity);
    }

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
