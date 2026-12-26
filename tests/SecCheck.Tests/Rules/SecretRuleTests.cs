using SecCheck.Rules;
using SecCheck.Rules.Secrets;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class SecretRuleTests : IDisposable
{
    // Put together here, so that secret scanners do not report this repository.
    private static readonly string GitHubToken = "ghp_" + new string('a', 20) + new string('1', 16);
    private static readonly string PemHeader = "-----BEGIN " + "PRIVATE KEY-----";

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("""{ "Jwt": { "Key": "s0me-real-key" } }""", "\"Jwt:Key\"")]
    [InlineData("""{ "ConnectionStrings": { "Db": "Host=x;Username=a;Password=s3cret" } }""", "\"ConnectionStrings:Db\"")]
    [InlineData("""{ "Redis": "redis://user:s3cret@host:6379" }""", "\"Redis\"")]
    [InlineData("""{ "Mail": [ { "Password": "s3cret" } ] }""", "\"Mail:Password\"")]
    [InlineData("""{ "Redis": "redis://app:${PASS}@one,redis://app:s3cret@two" }""", "\"Redis\"")]
    [InlineData("""{ "Db": "Host=x;Password=<set me>;Pwd=s3cret" }""", "\"Db\"")]
    [InlineData("""{ "Redis": "redis://:s3cret@host:6379" }""", "\"Redis\"")]
    [InlineData("""{ "Redis": "host:6379,password=s3cret" }""", "\"Redis\"")]
    [InlineData("""{ "Redis": "one.cache.example:6380,two:6380,ssl=True,password = s3cret,abortConnect=False" }""", "\"Redis\"")]
    [InlineData("""{ "Redis": "${HOST}:6379,Password=s3cret,ssl=True" }""", "\"Redis\"")]
    public void Appsettings_with_a_real_secret_is_found(string json, string name)
    {
        var finding = Assert.Single(ScanAppSettings(json));

        Assert.Contains(name, finding.Message);
        Assert.DoesNotContain("s3cret", finding.Message);
    }

    [Theory]
    [InlineData("""{ "Jwt": { "Key": "" } }""")]
    [InlineData("""{ "Jwt": { "Key": "<set in user secrets>", "Issuer": "JobTracker" } }""")]
    [InlineData("""{ "Jwt": { "Key": "your-secret-key-here" } }""")]
    [InlineData("""{ "Db": "Host=localhost;Username=a;Password=" }""")]
    [InlineData("""{ "Db": "Host=localhost;Password=${DB_PASSWORD}" }""")]
    [InlineData("""{ "Links": { "ResetPassword": "/reset-password", "Key": "plain" } }""")]
    [InlineData("""{ "Jwt": { /* "Key": "s3cret" */ "ExpiryMinutes": 15, }, }""")]
    [InlineData("""{ "Redis": "redis://app:${FIRST}@one,redis://app:${SECOND}@two" }""")]
    [InlineData("""{ "Redis": "redis://:${PASS}@host:6379" }""")]
    [InlineData("""{ "Redis": "redis://host:6379/0" }""")]
    [InlineData("""{ "Redis": "host:6379,password=${PASS},ssl=True" }""")]
    [InlineData("""{ "Redis": "host:6379,password=,ssl=True" }""")]
    [InlineData("""{ "Redis": "host:6379,ssl=True,resetpassword=s3cret" }""")]
    [InlineData("""{ "Redis": "Fields: name,password=required" }""")]
    [InlineData("""{ "Redis": "Connect to host:6379,password=required" }""")]
    [InlineData("""{ "Redis": "name,password=required" }""")]
    public void Appsettings_without_a_real_secret_is_not_reported(string json) => Assert.Empty(ScanAppSettings(json));

    [Fact]
    public void Appsettings_line_is_the_line_of_the_value() =>
        Assert.Equal(3, Assert.Single(ScanAppSettings("{\n \"A\": \"é\",\n \"Password\": \"s3cret\"\n}")).Line);

    [Fact]
    public void Appsettings_line_is_right_after_comments_lists_and_both_line_ends()
    {
        const string json = "{\r\n // a\n /* b\n c */ \"Pwd\": \"s3cret-1\",\r\n \"List\": [\n \"\",\n\n { \"Password\": \"s3cret-2\" } ],\n}\n";

        Assert.Equal([4, 8], ScanAppSettings(json).Select(f => f.Line));
    }

    [Fact]
    public void Text_with_half_a_character_hides_no_secret()
    {
        _folder.With("a/appsettings.json", """{ "Pwd": "s3cret-1", "Text": "\ud800", "\ud800": "x", "Password": "s3cret-2\ud800" }""")
            .With("b/appsettings.json", """{ "Password": "s3cret-3" }""");

        var result = _folder.Scan(new AppSettingsSecretRule());

        Assert.Equal(
            ["a/appsettings.json Pwd", "a/appsettings.json Password", "b/appsettings.json Password"],
            result.Findings.Select(f => $"{f.File.RelativePath} {f.Subject}"));
        Assert.True(result.IsComplete);
    }

    [Fact]
    public void Invalid_appsettings_makes_the_scan_incomplete()
    {
        _folder.With("App/appsettings.json", """{ "Password": """);

        Assert.False(_folder.Scan(new AppSettingsSecretRule()).IsComplete);
    }

    [Fact]
    public void Severity_depends_on_git()
    {
        _folder.With(".gitignore", "appsettings.Local.json")
            .With("appsettings.json", """{ "Password": "s3cret" }""")
            .With("appsettings.Local.json", """{ "Password": "s3cret" }""");
        Assert.All(Scan(), f => Assert.Equal(Severity.High, f.Severity));

        _folder.WithGit("appsettings.json");

        Assert.Equal(
            [("appsettings.json", Severity.Critical), ("appsettings.Local.json", Severity.Medium)],
            Scan().Select(f => (f.File.Name, f.Severity)));

        IReadOnlyList<Finding> Scan() => _folder.Scan(new AppSettingsSecretRule()).Findings;
    }

    [Fact]
    public void Known_tokens_are_found_in_any_text_file_and_not_twice()
    {
        _folder.With("README.md", $"one\ntwo {GitHubToken}")
            .With("App/appsettings.json", $$"""{ "GitHub": { "Token": "{{GitHubToken}}" } }""")
            .With("App/A.cs", $$"""class A { string token = "{{GitHubToken}}"; }""")
            .With(".env.example", GitHubToken)
            .With("example.env", GitHubToken);

        var findings = _folder.Scan([.. RuleSet.All]).Findings;

        Assert.Equal(5, findings.Count);
        Assert.All(findings, f => Assert.Equal("SEC002", f.Rule.Id));
        Assert.Equal(2, findings.Single(f => f.File.Name == "README.md").Line);
    }

    [Fact]
    public void A_private_key_needs_more_than_its_header()
    {
        _folder.With("key.pem", $"{PemHeader}\n{new string('A', 64)}")
            .With("App/Reader.cs", $$"""class R { bool Is(string s) => s.StartsWith("{{PemHeader}}"); }""");

        Assert.Equal("key.pem", Assert.Single(_folder.Scan(new KnownTokenRule()).Findings).File.Name);
    }

    [Theory]
    [InlineData("""string dbPassword = "s3cret-value";""")]
    [InlineData("""void M() { options.Password = "s3cret-value"; }""")]
    [InlineData("""void M() { var key = config["Jwt:Key"] ?? "s3cret-value"; }""")]
    [InlineData("""void M() { var key = Environment.GetEnvironmentVariable("JWT_KEY") ?? "s3cret-value"; }""")]
    [InlineData("""void M() { host.UseSetting("Jwt:Key", "s3cret-value"); }""")]
    [InlineData("""object D = new Dictionary<string, string> { ["Jwt:Key"] = "s3cret-value" };""")]
    [InlineData("""object D = new Dictionary<string, string> { { "Jwt:Key", "s3cret-value" } };""")]
    [InlineData("""void M() { users.CreateAsync(admin, "Adm1n-s3cret"); }""")]
    [InlineData("""bool M(string password) => password == "s3cret-value";""")]
    [InlineData("""void M() { options.UseNpgsql("Host=x;Password=s3cret"); }""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("s3cret"));""")]
    [InlineData("""string DbPassword => "s3cret-value";""")]
    [InlineData("""string DbPassword { get => "s3cret-value"; }""")]
    [InlineData("""string DbPassword { get { return "s3cret-value"; } }""")]
    [InlineData("""string GetPassword() { if (x) { return "s3cret-value"; } return Read(); }""")]
    [InlineData("""async Task<string> GetPasswordAsync() => "s3cret-value";""")]
    [InlineData("""void M() { string Password() => "s3cret-value"; }""")]
    [InlineData("""string dbPassword = $"s3cret-value";""")]
    [InlineData("""byte[] jwtKey = "s3cret-value"u8.ToArray();""")]
    [InlineData("""ReadOnlySpan<byte> JwtKey => "s3cret-value"u8;""")]
    [InlineData("""byte[] jwtKey = Encoding.UTF8.GetBytes("s3cret-value");""")]
    [InlineData("""string dbPassword = isLocal ? ("s3cret-value") : Read();""")]
    [InlineData("""object K = new SymmetricSecurityKey("s3cret"u8.ToArray());""")]
    [InlineData("""object K = new Old.InMemorySymmetricSecurityKey(Convert.FromBase64String("s3cret"));""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes($"s3cret"));""")]
    [InlineData("""object C = new NetworkCredential("admin", "s3cret-value");""")]
    [InlineData("""object C = new Azure.Identity.ClientSecretCredential(tenant, client, "s3cret-value");""")]
    [InlineData("""void M() { options.UseNpgsql($"Host={host};Password=s3cret"); }""")]
    [InlineData("""void M() { options.UseNpgsql($"Host={host};Password=s3cret;Database={name}"); }""")]
    [InlineData("""void M() { options.UseNpgsql($"Host=x;Password={first};Pwd=s3cret"); }""")]
    [InlineData("""void M() { options.UseNpgsql($"Host=x;Password=s3cret-value{more}"); }""")]
    [InlineData("""object R = ConnectionMultiplexer.Connect("localhost:6379,password=s3cret");""")]
    [InlineData("""object R = ConnectionMultiplexer.Connect($"{host}:{port},ssl={ssl},password=s3cret");""")]
    public void Hardcoded_secret_is_found(string member)
    {
        var finding = Assert.Single(ScanCode(member));

        Assert.Equal(Severity.High, finding.Severity);
        Assert.DoesNotContain("s3cret", finding.Message);
    }

    [Theory]
    [InlineData("""void M() { var key = config["Jwt:Key"] ?? "s3cret-value"; }""", "Jwt:Key")]
    [InlineData("""void M() { var key = config.GetValue<string>("Jwt:Key") ?? "s3cret-value"; }""", "Jwt:Key")]
    [InlineData("""void M() { var key = Environment.GetEnvironmentVariable("JWT_KEY") ?? "s3cret-value"; }""", "JWT_KEY")]
    [InlineData("""object D = new Dictionary<string, string> { { "Jwt:Key", "s3cret-value" } };""", "Jwt:Key")]
    [InlineData("""bool M(string password) => Hash(password) == "5e884898da28";""", "password")]
    [InlineData("""string GetDbPassword() { return "s3cret-value"; }""", "GetDbPassword")]
    [InlineData("""string DbPassword { get { return "s3cret-value"; } }""", "DbPassword")]
    public void Name_of_a_setting_is_shown(string member, string subject) =>
        Assert.Equal(subject, Assert.Single(ScanCode(member)).Subject);

    [Theory]
    [InlineData("""bool M(string p) => Hash("Leaked9Password") == "5e884898da28";""", "Hash(...)")]
    [InlineData("""string M() => settings.Own("Leaked9Password") ?? "s3cret-value";""", "Own(...)")]
    [InlineData("""string[] weak = { "Leaked9Password", "Welcome123!" };""", null)]
    [InlineData("""object weak = new List<string> { "Leaked9Password", "Welcome123!" };""", null)]
    [InlineData("""bool same = "Leaked9Password" == "Welcome123!";""", null)]
    [InlineData("""object C = new NetworkCredential("Leaked9Password", "s3cret-value");""", "NetworkCredential password")]
    public void Text_that_could_be_a_secret_is_not_shown_as_a_name(string member, string? subject)
    {
        var finding = ScanCode(member).SingleOrDefault();

        Assert.Equal(subject, finding?.Subject);
        Assert.DoesNotContain("Leaked", finding?.Message ?? "");
    }

    [Theory]
    [InlineData("""const string ResetPassword = "reset-password";""")]
    [InlineData("""const string AccessToken = "access_token";""")]
    [InlineData("""string Password { get; set; } = "";""")]
    [InlineData("""void M() { errors["Password"] = "Password needs at least 10 characters"; }""")]
    [InlineData("""void M() { var key = config["Jwt:Key"] ?? throw new Exception("Jwt:Key is missing 123"); }""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwt.Key));""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config["Jwt:Key"]));""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config.GetSection("Jwt:Key").Value!));""")]
    [InlineData("""object K = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(config.GetValue<string>("Jwt:Key")!));""")]
    [InlineData("""void M() { options.UseNpgsql($"Host=x;Password={password}"); }""")]
    [InlineData("""object Texts = new Dictionary<string, string> { { nameof(ResetPassword), "reset-password-v2" } };""")]
    [InlineData("""// string password = "s3cret-value";""")]
    [InlineData("""string PasswordHint => "8-characters!";""")]
    [InlineData("""string Password => "Choose a password with 10 characters";""")]
    [InlineData("""string ResetPassword() { return "reset-password"; }""")]
    [InlineData("""string GetPassword() { return Read("Settings:Db1"); }""")]
    [InlineData("""string GetPassword() { var ids = list.Select(x => { return "not-the-result-1"; }); return Read(); }""")]
    [InlineData("""string Password { get => _password; set { Log("password-changed-1"); } }""")]
    [InlineData("""string dbPassword = $"{prefix}-s3cret-1";""")]
    [InlineData("""string dbPassword = isLocal == "s3cret-value" ? Read() : "";""")]
    [InlineData("""void M() { options.UseNpgsql($"Host=x;Password={first}-{second}"); }""")]
    [InlineData("""void M() { Connect($"postgres://{user}:{password}@{host}/db1"); }""")]
    [InlineData("""void M() { Connect($"https://api:key-{apiKey}@host"); }""")]
    [InlineData("""object R = ConnectionMultiplexer.Connect($"{host}:6379,password={password},ssl=True");""")]
    [InlineData("""void M() { options.UseNpgsql($"Host=x;Password='{password}';Timeout=30"); }""")]
    [InlineData("""object C = new NetworkCredential("admin-user-1", password);""")]
    [InlineData("""object C = new NetworkCredential("admin", "<password>");""")]
    [InlineData("""object C = new NetworkCredential("admin", config["Smtp:Password1"]);""")]
    [InlineData("""object C = new Car("admin", "red-model-1");""")]
    public void Code_without_a_hardcoded_secret_is_not_reported(string member) => Assert.Empty(ScanCode(member));

    [Fact]
    public void Hardcoded_secret_in_test_code_is_low()
    {
        _folder.With("Tests/Tests.csproj", TestFolder.TestProject)
            .With("Tests/T.cs", """class T { string password = "s3cret-value"; }""");

        Assert.Equal(Severity.Low, Assert.Single(_folder.Scan(new HardcodedSecretRule()).Findings).Severity);
    }

    [Fact]
    public void Env_file_is_reported_unless_git_ignores_it()
    {
        _folder.With(".gitignore", "ignored/").With("ignored/.env", "").With("new/.env", "").With("tracked/.env", "")
            .With("tracked/prod.env", "").With("new/.envrc", "").With(".env.example", "").With("example.env", "")
            .WithGit("tracked/.env", "tracked/prod.env", ".env.example", "example.env");

        Assert.Equal(
            [
                ("tracked/.env", Severity.Critical), ("tracked/prod.env", Severity.Critical),
                ("new/.env", Severity.Medium), ("new/.envrc", Severity.Medium)
            ],
            _folder.Scan(new EnvFileRule()).Findings.Select(f => (f.File.RelativePath, f.Severity)));
    }

    private IReadOnlyList<Finding> ScanAppSettings(string json) =>
        _folder.With("App/appsettings.json", json).Scan(new AppSettingsSecretRule()).Findings;

    private IReadOnlyList<Finding> ScanCode(string member) =>
        _folder.With("App/Code.cs", $$"""class C { {{member}}{{"\n"}} }""").Scan(new HardcodedSecretRule()).Findings;
}
