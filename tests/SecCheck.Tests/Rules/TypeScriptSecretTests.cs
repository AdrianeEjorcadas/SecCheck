using SecCheck.Rules;
using SecCheck.Rules.Secrets;

namespace SecCheck.Tests.Rules;

public sealed class TypeScriptSecretTests : IDisposable
{
    private const string Value = "s3cret-value";

    private readonly TestFolder _folder = new();

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("const dbPassword = 'VALUE';", "dbPassword")]
    [InlineData("export const environment = { clientSecret: 'VALUE' };", "clientSecret")]
    [InlineData("const config = { 'api-key': `VALUE` };", "api-key")]
    [InlineData("class A { private readonly apiKey: string = 'VALUE'; }", "apiKey")]
    [InlineData("class A { apiKey?: string = 'VALUE'; }", "apiKey")]
    [InlineData("class A { 'api-key' = 'VALUE'; }", "api-key")]
    [InlineData("const config = { ['api-key']: 'VALUE' };", "api-key")]
    [InlineData("config['password'] = 'VALUE';", "password")]
    [InlineData("const a = config?.['password'] ?? 'VALUE';", "password")]
    [InlineData("const a = this.config!['password'] || 'VALUE';", "password")]
    [InlineData("const secret = config.secret ?? 'VALUE';", "secret")]
    [InlineData("if (form.password === 'VALUE') { }", "password")]
    [InlineData("headers.set('X-Api-Key', 'VALUE');", "X-Api-Key")]
    [InlineData("const headers = { Authorization: 'Basic VALUE' };", "Authorization header")]
    [InlineData("const db = 'postgres://admin:VALUE@localhost/app';", "connection string")]
    [InlineData("const db = 'redis://app:${PASS}@one,redis://app:VALUE@two';", "connection string")]
    [InlineData("const db = `Host=${host};Password=VALUE`;", "connection string")]
    [InlineData("const db = `Host=${host};Password=VALUE;Database=${name}`;", "connection string")]
    [InlineData("const db = `postgres://${user}:VALUE@${host}/app`;", "connection string")]
    [InlineData("const db = `Host=${`${a}${b}`};Password=VALUE`;", "connection string")]
    [InlineData("const db = `Host=x;Password=VALUE${ssl ? ';Ssl=true' : ''}`;", "connection string")]
    [InlineData("const db = `Host=${\n{ a: host }.a};Password=VALUE`;", "connection string")]
    public void Secret_is_found_without_its_value(string code, string subject)
    {
        var finding = Assert.Single(Scan(code.Replace("VALUE", Value)));

        Assert.Equal((subject, 1), (finding.Subject, finding.Line));
        Assert.DoesNotContain(Value, finding.Message);
    }

    [Theory]
    [InlineData("const password = '';")]
    [InlineData("const password = form.value.password1;")]
    [InlineData("const labels = { password: 'Use 8 characters or more' };")]
    [InlineData("const ACCESS_TOKEN = 'app.access-token.v2';")]
    [InlineData("const config = { accessToken: 'pk.abc123def456' };")]
    [InlineData("const apiKey = 'YOUR_API_KEY_123';")]
    [InlineData("const resetPassword = '/auth/reset-password/v1';")]
    [InlineData("const text = hasToken ? token : 'n/a-2024-x';")]
    [InlineData("headers.set('Authorization', 'Bearer ' + token);")]
    [InlineData("this.form.get('password').hasError('min8chars');")]
    [InlineData("// const password = 's3cret-value';")]
    [InlineData("const db = `postgres://${user}:${password}@${host}/app1`;")]
    [InlineData("const db = `Host=${host};Password=${first}-${second}`;")]
    [InlineData("const db = `Host=${host};Password='${password}';Timeout=30`;")]
    [InlineData("const url = `https://api:key-${apiKey}@host`;")]
    [InlineData("const resetPassword = `${base}/reset-password/v1`;")]
    [InlineData("const text = `Password=${`${a};`}s3cret-value`;")]
    public void Name_or_label_is_no_secret(string code) => Assert.Empty(Scan(code));

    [Theory]
    [InlineData("const a = env.a || 'Leaked5Password' || 'Welcome123!';")]
    [InlineData("const a = 'Leaked5Password' === 'Welcome123!';")]
    [InlineData("const a: 'Leaked5Password' = 'Leaked5Password';")]
    [InlineData("const a: 'b' | 'Leaked5Password' = 'Leaked5Password';")]
    [InlineData("const a = b ? c + 'Leaked5Password' : 'Welcome123!';")]
    [InlineData("const a = b ? [c, 'Leaked5Password'] : 'Welcome123!';")]
    [InlineData("const a = b ? ['Leaked5Password'] : 'Welcome123!';")]
    [InlineData("function f() { return ['Leaked5Password'] || 'Welcome123!'; }")]
    [InlineData("const a = !['Leaked5Password'] || 'Welcome123!';")]
    [InlineData("['Leaked5Password'] || 'Welcome123!';")]
    public void Text_that_could_be_a_secret_is_not_used_as_a_name(string code) => Assert.Empty(Scan(code));

    [Fact]
    public void Test_code_is_skipped()
    {
        _folder.With("web/src/login.spec.ts", $"const password = '{Value}';").With("web/e2e/login.ts", $"const password = '{Value}';");

        Assert.Empty(Scan(""));
    }

    [Theory]
    [InlineData(true, Severity.Critical, "git tracks this file, and every visitor of the app can read it")]
    [InlineData(false, Severity.High, "every visitor of the app can read it")]
    public void Secret_in_an_Angular_app_is_at_least_high(bool isTracked, Severity severity, string reason)
    {
        _folder.With("web/angular.json", "{}").With("web/src/environment.ts", $"const apiKey = '{Value}';");
        _folder.WithGit(isTracked ? ["web/src/environment.ts"] : []);

        var finding = Assert.Single(_folder.Scan(new HardcodedSecretRule()).Findings);

        Assert.Equal(severity, finding.Severity);
        Assert.Equal($"\"apiKey\" has a fixed value, and {reason}", finding.Message);
    }

    [Fact]
    public void Script_next_to_the_app_does_not_reach_the_browser()
    {
        _folder.With("web/angular.json", "{}").With("web/deploy.ts", $"const apiKey = '{Value}';").WithGit();

        Assert.Equal(Severity.Medium, Assert.Single(_folder.Scan(new HardcodedSecretRule()).Findings).Severity);
    }

    private IReadOnlyList<Finding> Scan(string code) =>
        _folder.With("web/src/a.ts", code).Scan(new HardcodedSecretRule()).Findings;
}
