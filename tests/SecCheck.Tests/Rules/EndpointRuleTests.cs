using SecCheck.Rules;
using SecCheck.Rules.Auth;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class EndpointRuleTests : IDisposable
{
    private const string OpenController = """
        public class OrdersController : ControllerBase
        {
            [HttpGet("orders")]
            public IActionResult Get() => Ok();
        }
        """;

    private const string Fallback =
        ".SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());";

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Open_endpoint_is_found_at_its_verb()
    {
        var finding = Assert.Single(Scan(OpenController));

        Assert.Equal((Severity.High, 3), (finding.Severity, finding.Line));
        Assert.Contains("GET \"orders\" (OrdersController.Get)", finding.Message);
    }

    [Theory]
    [InlineData("[Authorize]", "")]
    [InlineData("", "[Authorize(Roles = \"Admin\")]")]
    [InlineData("", "[Microsoft.AspNetCore.Authorization.AuthorizeAttribute]")]
    [InlineData("", "[AllowAnonymous]")]
    [InlineData("[ApiController, Authorize]", "")]
    public void Endpoint_with_a_decision_is_not_reported(string onClass, string onMethod) =>
        Assert.Empty(Scan(Controller(onClass, onMethod)));

    [Fact]
    public void Commented_authorize_is_named_as_the_cause()
    {
        Assert.Contains("commented out", Assert.Single(Scan(Controller("", "//[Authorize]"))).Message);
        Assert.Contains("commented out", Assert.Single(Scan(Controller("// [Authorize(Roles = \"A\")]", ""))).Message);
        Assert.DoesNotContain("commented out",
            Assert.Single(Scan(Controller("// No [Authorize] needed here.", ""))).Message);
    }

    [Fact]
    public void Allow_anonymous_on_the_class_beats_authorize_on_the_method() =>
        Assert.Contains("switches it off", Assert.Single(Scan(Controller("[AllowAnonymous]", "[Authorize]"))).Message);

    [Fact]
    public void Usual_public_endpoints_are_low()
    {
        var findings = Scan("""
            public class AuthController : ControllerBase
            {
                [HttpPost("forgot-password")] public IActionResult Forgot() => Ok();
                [HttpPost] public Task<IActionResult> LoginAsync() => null!;
                [HttpPost("change-password")] public IActionResult Change() => Ok();
            }
            """);

        Assert.Equal([Severity.High, Severity.Low, Severity.Low], findings.Select(f => f.Severity));
        Assert.Contains("change-password", findings[0].Message);
    }

    [Fact]
    public void Authorize_is_inherited_across_files_and_projects()
    {
        _folder.With("App/App.csproj", """
                <Project Sdk="Microsoft.NET.Sdk.Web">
                  <ItemGroup><ProjectReference Include="..\Shared\Shared.csproj" /></ItemGroup>
                </Project>
                """)
            .With("Shared/Shared.csproj", """<Project Sdk="Microsoft.NET.Sdk" />""")
            .With("Shared/Base.cs", "[Authorize] public abstract class BaseApiController : ControllerBase { }");

        Assert.Empty(Scan(OpenController.Replace(": ControllerBase", ": BaseApiController")));
    }

    [Fact]
    public void Endpoint_inherited_from_an_open_base_class_is_found() =>
        Assert.Single(Scan("""
            public abstract class CrudController : ControllerBase { [HttpGet] public IActionResult Get() => Ok(); }
            public class CarsController : CrudController { }
            """));

    [Fact]
    public void Unknown_base_class_is_a_limit_and_not_a_finding()
    {
        var result = _folder.With("App/C.cs", OpenController.Replace(": ControllerBase", ": VendorController"))
            .Scan(new MissingAuthorizationRule());

        Assert.Empty(result.Findings);
        Assert.Contains(result.Gaps, g => g.Message.Contains("VendorController") && !g.IsFailure);
    }

    [Fact]
    public void Own_authorization_attribute_counts() =>
        Assert.Empty(Scan("public class AdminOnlyAttribute : AuthorizeAttribute { }\n" + Controller("", "[AdminOnly]")));

    [Theory]
    [InlineData("services.AddAuthorizationBuilder()" + Fallback)]
    [InlineData("options.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build();")]
    [InlineData("options.FallbackPolicy = options.DefaultPolicy;")]
    [InlineData("var p = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build(); b.SetFallbackPolicy(p);")]
    [InlineData("app.MapControllers().RequireAuthorization();")]
    [InlineData("app.MapGroup(\"/api\").RequireAuthorization().MapControllers();")]
    [InlineData("options.Filters.Add(new AuthorizeFilter());")]
    public void Global_policy_protects_every_endpoint(string statement)
    {
        _folder.With("App/Setup.cs", "static class Setup { static void Add() { " + statement + " } }");

        Assert.Empty(Scan(OpenController));
    }

    [Theory]
    [InlineData("b.SetFallbackPolicy(null);")]
    [InlineData("// b" + Fallback)]
    [InlineData("app.MapControllers();")]
    [InlineData("app.MapHub<Chat>(\"/chat\").RequireAuthorization();")]
    public void Something_that_is_not_a_global_policy_does_not_protect(string statement)
    {
        _folder.With("App/Setup.cs", "static class Setup { static void Add() { " + statement + "\n } }");

        Assert.Single(Scan(OpenController));
    }

    [Fact]
    public void Policy_of_another_api_does_not_count()
    {
        _folder.With("Other/Other.csproj", TestFolder.WebProject).With("Other/Program.cs", "b" + Fallback);

        Assert.Single(Scan(OpenController));
    }

    [Fact]
    public void Public_method_without_a_verb_is_an_endpoint_when_the_controller_has_a_route()
    {
        var findings = Scan("""
            [Route("api/cars")]
            public class CarsController : ControllerBase
            {
                public IActionResult Forgotten() => Ok();
                private void Helper() { }
                [NonAction] public void Other() { }
            }
            """);

        Assert.Contains("Forgotten", Assert.Single(findings).Message);
    }

    [Theory]
    [InlineData("env-check", "Get", true)]
    [InlineData("status", "GetDebugInfo", true)]
    [InlineData("test", "Get", true)]
    [InlineData("test-results", "Get", false)]
    [InlineData("envelopes", "Get", false)]
    public void Public_diagnostic_endpoint_is_found(string route, string method, bool expected)
    {
        var code = $$"""
            public class AppController : ControllerBase
            {
                [HttpGet("{{route}}"), AllowAnonymous] public IActionResult {{method}}() => Ok();
            }
            """;

        Assert.Equal(expected, Scan(code, new DiagnosticEndpointRule()).Count == 1);
        Assert.Empty(Scan(code.Replace("AllowAnonymous", "Authorize"), new DiagnosticEndpointRule()));
    }

    private static string Controller(string onClass, string onMethod) => $$"""
        {{onClass}}
        public class CarsController : ControllerBase
        {
            {{onMethod}}
            [HttpGet]
            public IActionResult Get() => Ok();
        }
        """;

    private IReadOnlyList<Finding> Scan(string code, IRule? rule = null)
    {
        var result = _folder.With("App/C.cs", code).Scan(rule ?? new MissingAuthorizationRule());
        Assert.True(result.IsComplete);
        return result.Findings;
    }
}
