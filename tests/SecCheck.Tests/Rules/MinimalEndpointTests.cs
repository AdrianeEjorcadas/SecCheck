using SecCheck.Rules;
using SecCheck.Rules.Auth;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class MinimalEndpointTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("""app.MapGet("/cars", () => "x");""", "GET /cars")]
    [InlineData("""app.MapPost("cars/{id:int}", Save).WithName("save").RequireCors("x");""", "POST /cars/{id:int}")]
    [InlineData("""app.MapGroup("/api").MapGroup("/cars").MapDelete("/{id}", Delete);""", "DELETE /api/cars/{id}")]
    [InlineData("""var api = app.MapGroup("/api"); var cars = api.MapGroup("cars"); cars.MapPut("/", Save);""", "PUT /api/cars")]
    [InlineData("""app.UseAuthentication(); app.UseAuthorization(); app.MapPatch("/cars", Save);""", "PATCH /cars")]
    [InlineData("""app.MapGet("/", X);""", "GET /")]
    [InlineData("""app.MapGroup(prefix).MapGet($"/cars", X);""", "GET /{?}/{?}")]
    [InlineData("""app.MapMethods("/cars", ["GET", "HEAD"], Save);""", "Any method /cars")]
    [InlineData("""app.MapGet("/a", X).RequireAuthorization(); app.MapGet("/b", X);""", "GET /b")]
    [InlineData("""app.MapGroup("/a").RequireAuthorization(); app.MapGroup("/a").MapGet("/b", X);""", "GET /a/b")]
    [InlineData("""app.Map("/cars", () => "x");""", "Any method /cars")]
    [InlineData("""app.MapGroup("/api").Map("/cars", (int id, Db db) => "x");""", "Any method /api/cars")]
    [InlineData("""app.Map("/cars", (HttpContext context) => Save(context));""", "Any method /cars")]
    [InlineData("""app.Map("/cars", context => context.Response.WriteAsync("x"));""", "Any method /cars")]
    [InlineData("""app.Map("/cars", context => { Log(context.User); return Save(context); });""", "Any method /cars")]
    [InlineData("""app.Map("/cars", async c => await Handle(c));""", "Any method /cars")]
    [InlineData("""app.Map("/cars", All); static string All(Db db) => "x";""", "Any method /cars")]
    [InlineData("""app.Map("cars", () => "x");""", "Any method /cars")]
    [InlineData("""app.Map(Routes.Cars, () => "x");""", "Any method /{?}")]
    [InlineData("""app.UseEndpoints(routes => routes.Map("/cars", () => "x"));""", "Any method /cars")]
    [InlineData("""app.MapFallback(() => Results.NotFound(Find()));""", "Fallback /")]
    [InlineData("""app.MapFallback(X);""", "Fallback /")]
    [InlineData("""app.MapGroup("/api").MapFallback("{**rest}", X);""", "Fallback /api/{**rest}")]
    public void Open_endpoint_is_found_with_its_whole_route(string code, string expected)
    {
        var finding = Assert.Single(Scan(code).Findings);

        Assert.Equal((Severity.High, expected, 2), (finding.Severity, finding.Subject, finding.Line));
        Assert.Equal($"{expected} is open to everyone", finding.Message);
    }

    [Theory]
    [InlineData("""app.MapGet("/cars", X).RequireAuthorization();""")]
    [InlineData("""app.MapGet("/cars", X).WithName("cars").RequireAuthorization("Admin").WithTags("x");""")]
    [InlineData("""app.MapGet("/cars", X).AllowAnonymous();""")]
    [InlineData("""app.MapGet("/cars", [Authorize] () => "x");""")]
    [InlineData("""app.MapGet("/cars", X).WithMetadata(new AuthorizeAttribute("Admin"));""")]
    [InlineData("""app.MapGroup("/api").RequireAuthorization().MapGroup("/cars").MapGet("/", X);""")]
    [InlineData("""var api = app.MapGroup("/api").RequireAuthorization(); api.MapGet("/cars", X);""")]
    [InlineData("""var api = app.MapGroup("/api"); api.MapGet("/cars", X); api.RequireAuthorization();""")]
    [InlineData("""var api = app.MapGroup("/api"); api.WithTags("x").RequireAuthorization(); api.MapGet("/cars", X);""")]
    [InlineData("""var cars = app.MapGet("/cars", X); cars.RequireAuthorization();""")]
    [InlineData("""var api = app.MapGroup("/").RequireAuthorization(); api.MapGroup("/public").AllowAnonymous().MapGet("/cars", X);""")]
    [InlineData("""app.Map("/cars", () => "x").RequireAuthorization();""")]
    [InlineData("""app.Map("/cars", X).AllowAnonymous();""")]
    [InlineData("""app.MapFallback(X).RequireAuthorization();""")]
    [InlineData("""b.SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build()); app.Map("/cars", X);""")]
    public void Endpoint_with_a_decision_is_not_reported(string code) => AssertNothing(Scan(code));

    [Theory]
    [InlineData("""app.Map("/x", branch => branch.Run(X));""")]
    [InlineData("""app.Map("/x", branch => { var a = branch.ApplicationServices; branch.UseRouting(); });""")]
    [InlineData("""app.Map("/x", (IApplicationBuilder branch) => Add(branch));""")]
    [InlineData("""app.Map("/x", Add); static void Add(IApplicationBuilder branch) { }""")]
    [InlineData("""app.Map("/x", true, branch => Add(branch));""")]
    [InlineData("""mapper.Map(a, b); mapper.Map("a", "b"); mapper.Map<Car>("Name", car => car.Name); cache.MapGet("one argument");""")]
    [InlineData("""app.MapFallbackToFile("index.html");""")]
    [InlineData("""app.Map("/api/{**rest}", () => Results.NotFound()); app.MapFallback(() => TypedResults.NotFound(new { Message = "x" }));""")]
    public void Method_that_adds_no_endpoint_to_protect_is_not_reported(string code) => AssertNothing(Scan(code));

    [Fact]
    public void Allow_anonymous_on_a_group_beats_a_login_on_the_endpoint()
    {
        var finding = Assert.Single(
            Scan("""app.MapGroup("/api").AllowAnonymous().MapGet("/cars", X).RequireAuthorization();""").Findings);

        Assert.Contains("AllowAnonymous on a group around it switches that off", finding.Message);
    }

    [Theory]
    [InlineData("[Authorize]", 0)]
    [InlineData("[AllowAnonymous]", 0)]
    [InlineData("", 1)]
    public void Attribute_on_the_handler_counts(string attribute, int expected)
    {
        _folder.With("App/Cars.cs", $"public static class Cars {{ {attribute} public static string All() => null!; }}")
            .With("App/Vans.cs", "public static class Vans { [Authorize] public static string All() => null!; }");

        Assert.Equal(expected, Scan("""app.MapGet("/cars", Cars.All);""").Findings.Count);
    }

    [Theory]
    [InlineData("""app.MapPost("/auth/login", X);""")]
    [InlineData("""app.MapPost("/auth", LoginAsync);""")]
    public void Usual_public_endpoint_is_low(string code)
    {
        var finding = Assert.Single(Scan(code).Findings);

        Assert.Equal(Severity.Low, finding.Severity);
        Assert.Contains("Add .AllowAnonymous()", finding.Message);
    }

    [Theory]
    [InlineData("app.MapPost(\"/register\", X);\n//.RequireAuthorization(\"Admin\");", true)]
    [InlineData("app.MapPost(\"/register\", X)\n    //.RequireAuthorization()\n    ;", true)]
    [InlineData("app.MapPost(\"/register\", X);\n// Next\n//app.MapGet(\"/x\", X).RequireAuthorization();", false)]
    public void Login_that_was_commented_out_is_named_as_the_cause(string code, bool expected)
    {
        var finding = Assert.Single(Scan(code).Findings);

        Assert.Equal(expected, finding.Message.EndsWith("because its RequireAuthorization is commented out"));
        Assert.Equal(expected ? Severity.High : Severity.Low, finding.Severity);
    }

    [Theory]
    [InlineData("app.MapCars();", "GET /cars")]
    [InlineData("CarEndpoints.MapCars(app);", "GET /cars")]
    [InlineData("app.MapGroup(\"/api\").MapCars();", "GET /api/cars")]
    [InlineData("app.MapGroup(\"/a\").RequireAuthorization().MapCars(); app.MapGroup(\"/b\").MapCars();", "GET /cars")]
    [InlineData("app.MapCars().RequireAuthorization();", null)]
    [InlineData("app.MapGroup(\"/api\").RequireAuthorization().MapCars();", null)]
    [InlineData("var api = app.MapGroup(\"/api\").RequireAuthorization(); CarEndpoints.MapCars(api);", null)]
    public void Own_method_is_judged_by_its_calls(string call, string? expected)
    {
        _folder.With("App/CarEndpoints.cs", """
            public static class CarEndpoints
            {
                public static RouteGroupBuilder MapCars(this IEndpointRouteBuilder routes)
                {
                    var group = routes.MapGroup("/cars");
                    group.MapGet("/", () => "x");
                    return group;
                }
            }
            """);

        Assert.Equal(expected, Scan(call).Findings.SingleOrDefault()?.Subject);
    }

    [Fact]
    public void Login_after_a_call_does_not_reach_an_endpoint_that_the_method_does_not_return()
    {
        _folder.With("App/CarEndpoints.cs", """
            public static class CarEndpoints
            {
                public static RouteGroupBuilder MapCars(this IEndpointRouteBuilder routes)
                {
                    routes.MapGet("/open", () => "x");
                    var group = routes.MapGroup("/cars");
                    return group;
                }
            }
            """);

        Assert.Equal("GET /open", Assert.Single(Scan("app.MapCars().RequireAuthorization();").Findings).Subject);
    }

    [Fact]
    public void Methods_with_the_same_name_are_not_mixed_up()
    {
        const string Endpoints = """
            public static class NAME { public static void Map(WebApplication app) => app.MapGet("/NAME", () => "x"); }
            """;
        _folder.With("App/Cars.cs", Endpoints.Replace("NAME", "Cars")).With("App/Vans.cs", Endpoints.Replace("NAME", "Vans"));

        var result = Scan("Cars.Map(app.MapGroup(\"/a\").RequireAuthorization()); Vans.Map(app);");

        Assert.Equal("GET /Vans", Assert.Single(result.Findings).Subject);
    }

    [Theory]
    [InlineData("e.RequireAuthorization(\"Admin\")", 0)]
    [InlineData("e.WithTags(\"x\")", 1)]
    public void Own_method_that_requires_a_login_counts(string body, int expected)
    {
        _folder.With("App/Ext.cs", $$"""
            public static class Ext { public static T Protect<T>(this T e) where T : IEndpointConventionBuilder => {{body}}; }
            """);

        Assert.Equal(expected, Scan("""app.MapGet("/cars", X).Protect();""").Findings.Count);
    }

    [Theory]
    [InlineData("""app.MapGet("/cars", X).RequirePermission("x");""", "authorization method whose code is not in this folder")]
    [InlineData("""app.MapGet("/cars", X).AddEndpointFilter<ApiKeyFilter>();""", "authorization method whose code is not in this folder")]
    [InlineData("""app.MapHub<Chat>("/chat");""", "MapHub adds endpoints from a package")]
    [InlineData("""app.Map("/cars", X);""", "Any method /cars: the scan cannot see whether this Map adds an endpoint")]
    [InlineData("""app.Map("/cars", c => Handle(c));""", "cannot see whether this Map adds an endpoint")]
    [InlineData("""app.Map(Routes.Cars, pipeline);""", "Any method /{?}: the scan cannot see whether this Map adds an endpoint")]
    [InlineData("""other.Map("cars", () => "x");""", "cannot see whether this Map adds an endpoint")]
    [InlineData("""static class A { static void Add(WebApplication app) => app.MapGet("/cars", X); }""", "cannot see where the method")]
    public void What_the_scan_cannot_see_is_a_limit(string code, string expected)
    {
        var result = Scan(code);

        Assert.Empty(result.Findings);
        Assert.Contains(expected, Assert.Single(result.Gaps).Message);
    }

    [Fact]
    public void Protected_hub_is_not_mentioned() =>
        AssertNothing(Scan("""app.MapHub<Chat>("/chat").RequireAuthorization();"""));

    [Theory]
    [InlineData("b.SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());", 0)]
    [InlineData("app.MapControllers().RequireAuthorization();", 1)]
    [InlineData("options.Filters.Add(new AuthorizeFilter());", 1)]
    public void Setting_that_only_protects_controllers_does_not_count(string setting, int expected)
    {
        var result = Scan($"{setting} app.MapGet(\"/cars\", X);");

        Assert.Equal(expected, result.Findings.Count);
        Assert.Empty(result.Gaps);
    }

    [Theory]
    [InlineData("""app.MapGet("/env-check", X).AllowAnonymous();""", Severity.High)]
    [InlineData("""app.MapGet("/status", GetDebugInfo);""", Severity.High)]
    [InlineData("""app.Map("/debug", () => "x");""", Severity.High)]
    [InlineData("""if (app.Environment.IsDevelopment()) { app.MapGet("/debug", X); }""", Severity.Low)]
    [InlineData("""app.MapOpenApi();""", Severity.Low)]
    [InlineData("""app.MapGet("/debug", X).RequireAuthorization("Admin");""", null)]
    [InlineData("""app.MapOpenApi().RequireAuthorization();""", null)]
    [InlineData("""if (app.Environment.IsDevelopment()) { app.MapOpenApi(); }""", null)]
    public void Public_diagnostic_endpoint_is_found(string code, Severity? expected) =>
        Assert.Equal(expected, Scan(code, new DiagnosticEndpointRule()).Findings.SingleOrDefault()?.Severity);

    [Fact]
    public void Class_with_a_diagnostic_name_does_not_make_its_endpoints_diagnostic()
    {
        _folder.With("App/ConfigurationExtensions.cs", """
            static class ConfigurationExtensions { static void Setup(WebApplication app) => app.MapGet("/cars", X); }
            """);

        Assert.Empty(Scan("ConfigurationExtensions.Setup(app);", new DiagnosticEndpointRule()).Findings);
    }

    [Fact]
    public void Endpoint_for_development_is_low_and_an_api_description_is_no_forgotten_login()
    {
        var finding = Assert.Single(
            Scan("""app.MapOpenApi(); if (app.Environment.IsDevelopment()) { app.MapGet("/cars", X); }""").Findings);

        Assert.Equal((Severity.Low, "GET /cars"), (finding.Severity, finding.Subject));
    }

    private static void AssertNothing(ScanResult result)
    {
        Assert.Empty(result.Findings);
        Assert.Empty(result.Gaps);
    }

    private ScanResult Scan(string code, IRule? rule = null)
    {
        var result = _folder
            .With("App/Program.cs", $"var app = WebApplication.CreateBuilder(args).Build();\n{code}\n")
            .Scan(rule ?? new MissingAuthorizationRule());
        Assert.True(result.IsComplete);
        return result;
    }
}
