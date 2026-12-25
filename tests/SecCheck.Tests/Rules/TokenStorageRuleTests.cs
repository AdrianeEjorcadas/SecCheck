using SecCheck.Rules;
using SecCheck.Rules.Browser;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class TokenStorageRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("localStorage.setItem('accessToken', value);", "localStorage accessToken")]
    [InlineData("window.sessionStorage.setItem(\"jwt\", value);", "sessionStorage jwt")]
    [InlineData("localStorage.setItem(this.KEY, value);", "localStorage refresh_token")]
    [InlineData("localStorage.setItem(KEYS.access, value);", "localStorage app.token")]
    [InlineData("localStorage.setItem(`${user.id}-token`, value);", "localStorage -token")]
    [InlineData("localStorage.setItem(StorageKey.IdToken, value);", "localStorage IdToken")]
    [InlineData("localStorage.setItem('auth', response.accessToken);", "localStorage accessToken")]
    [InlineData("localStorage.setItem('auth', this.getToken());", "localStorage getToken")]
    [InlineData("localStorage.setItem('auth', JSON.stringify({ name, tokens }));", "localStorage tokens")]
    [InlineData("localStorage['token'] = value;", "localStorage token")]
    [InlineData("localStorage.token = value;", "localStorage token")]
    [InlineData("this.store.setItem('token', value);", "sessionStorage token")]
    [InlineData("localStorage.setItem('password', value);", "localStorage password")]
    public void Token_in_browser_storage_is_medium(string code, string subject)
    {
        var result = Scan(code);

        var finding = Assert.Single(result.Findings);
        Assert.Equal((Severity.Medium, subject, 6), (finding.Severity, finding.Subject, finding.Line));
        Assert.Equal(subject.StartsWith("localStorage"), finding.Message.EndsWith("also after the browser was closed"));
        Assert.Empty(result.Gaps);
    }

    [Theory]
    [InlineData("localStorage.setItem('theme', value);")]
    [InlineData("localStorage.setItem(this.THEME, next);")]
    [InlineData("localStorage.theme = value;")]
    [InlineData("localStorage.setItem('csrfToken', value);")]
    [InlineData("localStorage.setItem('push', pushToken);")]
    [InlineData("localStorage.setItem('signedIn', token ? 'yes' : 'no');")]
    [InlineData("localStorage.setItem('user', this.decodeToken(value));")]
    [InlineData("localStorage.getItem('token'); localStorage.removeItem('token');")]
    [InlineData("this.cache.setItem('token', value);")]
    [InlineData("// localStorage.setItem('token', value);")]
    public void Other_storage_is_fine(string code)
    {
        var result = Scan(code);

        Assert.Empty(result.Findings);
        Assert.Empty(result.Gaps);
    }

    [Fact]
    public void Unknown_key_is_a_limit()
    {
        var result = Scan("localStorage.setItem(key, value);");

        Assert.Empty(result.Findings);
        Assert.Equal("src/auth.ts:6: cannot see what this puts in localStorage", Assert.Single(result.Gaps).Message);
        Assert.True(result.IsComplete);
    }

    [Fact]
    public void Test_code_is_skipped()
    {
        _folder.With("e2e/login.ts", "localStorage.setItem('token', value);");

        Assert.Empty(Scan("").Findings);
    }

    private ScanResult Scan(string code) => _folder.With("src/auth.ts", $$"""
        const KEYS = { theme: 'theme', access: 'app.token' } as const;
        export class Auth {
          private readonly KEY = 'refresh_token'; private store = sessionStorage;
          private readonly THEME = 'app.theme';
          save(key: string, value: string, response: Login, next: string): void {
            {{code}}
          }
        }
        """).Scan(new TokenStorageRule());
}
