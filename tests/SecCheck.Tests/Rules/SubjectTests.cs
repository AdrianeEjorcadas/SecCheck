using SecCheck.Rules;

namespace SecCheck.Tests.Rules;

/// <summary>
/// People write these names in their ignore file. A change here makes their entries stop matching, so it is a breaking
/// change.
/// </summary>
public sealed class SubjectTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Fact]
    public void Every_rule_names_its_subject()
    {
        _folder.With("App/appsettings.json", """{ "Jwt": { "Key": "s3cret" } }""")
            .With("notes.txt", "ghp_" + new string('1', 36))
            .With("App/.env", "")
            .With("App/C.cs", """
                public class AppController : ControllerBase { [HttpGet("env")] public IActionResult Env() => Ok(); }
                class Setup
                {
                    string dbPassword = "s3cret-value";
                    void Add()
                    {
                        host.UseSetting("Jwt:Key", "s3cret-value");
                        users.CreateAsync(admin, "Adm1n-s3cret");
                        options.UseNpgsql("Host=x;Password=s3cret");
                        key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("s3cret"));
                        parameters.ValidateAudience = false;
                        cors.AddPolicy("a", p => p.AllowAnyOrigin());
                        Run("DELETE FROM users WHERE name = '" + name + "'");
                        Process.Start("cmd", "/c " + name);
                    }
                }
                """)
            .With("web/a.ts", "localStorage.setItem('accessToken', t); el.innerHTML = article.body; const apiKey = 's3cret-value';")
            .With("web/b.ts", "const auth: HttpInterceptorFn = (req, next) => next(req.clone({ setHeaders: { Authorization: t } }));")
            .WithGit();

        var subjects = _folder.Scan([.. RuleSet.All]).Findings
            .Select(f => $"{f.Rule.Id} {f.Subject}")
            .Order(StringComparer.Ordinal);

        Assert.Equal(
            [
                "AUTH001 AppController.Env",
                "AUTH002 ValidateAudience",
                "AUTH003 AllowAnyOrigin",
                "AUTH004 AppController.Env",
                "AUTH005 localStorage accessToken",
                "AUTH006 auth",
                "INJ001 Setup.Add DELETE users",
                "INJ002 Setup.Add cmd",
                "INJ003 innerHTML article.body",
                "SEC001 Jwt:Key",
                "SEC002 GitHub token",
                "SEC003 CreateAsync password",
                "SEC003 Jwt:Key",
                "SEC003 apiKey",
                "SEC003 connection string",
                "SEC003 dbPassword",
                "SEC003 signing key",
                "SEC004 .env"
            ],
            subjects);
    }
}
