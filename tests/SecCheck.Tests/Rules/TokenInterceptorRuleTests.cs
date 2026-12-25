using SecCheck.Rules;
using SecCheck.Rules.Browser;
using SecCheck.Scanning;

namespace SecCheck.Tests.Rules;

public sealed class TokenInterceptorRuleTests : IDisposable
{
    private const string Add = "req = req.clone({ setHeaders: { Authorization: `Bearer ${token}` } });";

    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData(Add + " return next(req);")]
    [InlineData("if (token) { " + Add + " } return next(req);")]
    [InlineData("return next(req.clone({ headers: req.headers.set('Authorization', token) }));")]
    [InlineData("return next(req.clone({ setHeaders: { 'X-Auth-Token': token } }));")]
    [InlineData("if (req.context.get(SKIP)) return next(req); " + Add + " return next(req);")]
    [InlineData("console.log(req.url); " + Add + " return next(req);")]
    [InlineData(Add + " if (!req.url.startsWith(API)) { return next(req); } return next(req);")] // Too late.
    public void Token_for_every_request_is_low(string body)
    {
        var finding = Assert.Single(Scan(body).Findings);

        Assert.Equal((Severity.Low, "authInterceptor", 3), (finding.Severity, finding.Subject, finding.Line));
        Assert.EndsWith("to every request, also to other sites", finding.Message);
    }

    [Theory]
    [InlineData("if (req.url.includes('/login')) return next(req); " + Add + " return next(req);")]
    [InlineData("if (SKIP.some(url => req.url.includes(url))) { return next(req); } " + Add + " return next(req);")]
    [InlineData("if (!req.url.includes('/login')) { " + Add + " } return next(req);")]
    [InlineData("if (req.url !== LOGIN && token) { " + Add + " } return next(req);")]
    [InlineData("const isPublic = req.url.endsWith('/login'); if (!isPublic) { " + Add + " } return next(req);")]
    [InlineData("if (req.url.startsWith('http')) { " + Add + " } return next(req);")]
    [InlineData("if (req.url.includes('/login')) { return next(req); } else { " + Add + " return next(req); }")]
    public void List_of_addresses_to_skip_is_not_enough(string body) =>
        Assert.Contains("that is not on a list", Assert.Single(Scan(body).Findings).Message);

    [Theory]
    [InlineData("if (!req.url.startsWith(API)) return next(req); " + Add + " return next(req);")]
    [InlineData("if (!isApiUrl(req.url)) { return next(req); } " + Add + " return next(req);")]
    [InlineData("if (!isApi(req) || !token) { return next(req); } " + Add + " return next(req);")]
    [InlineData("if (token && req.url.startsWith(API)) { " + Add + " } return next(req);")]
    [InlineData("const isApi = req.url.startsWith(API); if (token && isApi) { " + Add + " } return next(req);")]
    [InlineData("const isOther = !req.url.startsWith(API); if (isOther) return next(req); " + Add + " return next(req);")]
    [InlineData("if (!(req.url.startsWith(API) && token)) return next(req); " + Add + " return next(req);")]
    [InlineData("if (req.url.startsWith('http')) return next(req); " + Add + " return next(req);")]
    [InlineData("if (req.url.startsWith(API) === false) return next(req); " + Add + " return next(req);")]
    [InlineData("return next(req.url.startsWith(API) ? req.clone({ setHeaders: { Authorization: token } }) : req);")]
    [InlineData("return next(!req.url.startsWith(API) ? req : req.clone({ setHeaders: { Authorization: token } }));")]
    [InlineData("return next(req.clone({ url: API + req.url, setHeaders: { Authorization: token } }));")]
    [InlineData("return next(req.clone({ setHeaders: { 'X-Requested-With': 'x', 'X-CSRF-Token': token } }));")]
    [InlineData("const old = req.headers.get('Authorization'); return next(req);")]
    public void Token_for_named_addresses_only_is_safe(string body) => AssertNothing(Scan(body));

    [Fact]
    public void Header_that_is_made_first_and_used_under_a_condition_is_a_limit()
    {
        var result = Scan("const headers = req.headers.set('Authorization', token); if (req.url.startsWith(API)) { req = req.clone({ headers }); } return next(req);");

        Assert.Empty(result.Findings);
        Assert.Equal("src/auth.ts:3: cannot see which sites get the login token", Assert.Single(result.Gaps).Message);
    }

    [Theory]
    [InlineData("return next.handle(this.withToken(req));", true)]
    [InlineData("return this.api.isOurs(req.url) ? next.handle(this.withToken(req)) : next.handle(req);", false)]
    [InlineData("if (!req.url.startsWith(this.api)) { return next.handle(req); } return next.handle(this.withToken(req));", false)]
    public void Class_with_a_helper_method_is_followed(string body, bool isFound)
    {
        var result = ScanFile($$"""
            export class AuthInterceptor implements HttpInterceptor {
              intercept(req: HttpRequest<unknown>, next: HttpHandler): Observable<HttpEvent<unknown>> {
                {{body}}
              }
              private withToken(request: HttpRequest<unknown>): HttpRequest<unknown> {
                return request.clone({ setHeaders: { Authorization: this.token } });
              }
            }
            """);

        Assert.Equal(isFound ? "AuthInterceptor" : null, result.Findings.SingleOrDefault()?.Subject);
        Assert.Empty(result.Gaps);
    }

    [Theory]
    [InlineData("export function auth(req: HttpRequest<unknown>, next: HttpHandlerFn) { return next(req.clone({ setHeaders: { Authorization: t } })); }", 1)]
    [InlineData("export const auth: HttpInterceptorFn = (req, next) => next(req.clone({ setHeaders: { Authorization: t } }));", 1)]
    [InlineData("export class Api { load(req: string) { return this.http.get(URL, { headers: { Authorization: t } }); } }", 0)]
    public void Only_interceptors_are_judged(string code, int expected) => Assert.Equal(expected, ScanFile(code).Findings.Count);

    [Fact]
    public void Retry_without_the_check_is_found()
    {
        var finding = Assert.Single(Scan($$"""
            if (req.url.startsWith(API)) { {{Add}} }
                return next(req).pipe(catchError(error => {
                  {{Add}}
                  return next(req);
                }));
            """).Findings);

        Assert.Equal(5, finding.Line);
    }

    private static void AssertNothing(ScanResult result)
    {
        Assert.Empty(result.Findings);
        Assert.Empty(result.Gaps);
    }

    private ScanResult Scan(string body) => ScanFile($$"""
        export const authInterceptor: HttpInterceptorFn = (req, next) => {
          const token = inject(TokenService).token;
          {{body}}
        };
        """);

    private ScanResult ScanFile(string code)
    {
        var result = _folder.With("src/auth.ts", code).Scan(new TokenInterceptorRule());
        Assert.True(result.IsComplete);
        return result;
    }
}
