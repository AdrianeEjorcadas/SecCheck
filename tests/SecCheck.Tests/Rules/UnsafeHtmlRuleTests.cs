using SecCheck.Rules;
using SecCheck.Rules.Browser;

namespace SecCheck.Tests.Rules;

public sealed class UnsafeHtmlRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("this.sanitizer.bypassSecurityTrustHtml(article.body);", "bypassSecurityTrustHtml article.body")]
    [InlineData("this.sanitizer.bypassSecurityTrustHtml(`<b>${input}</b>`);", "bypassSecurityTrustHtml input")]
    [InlineData("this.host.nativeElement.innerHTML = input;", "innerHTML input")]
    [InlineData("el.innerHTML += '<li>' + input + '</li>';", "innerHTML input")]
    [InlineData("el.outerHTML = this.render(input);", "outerHTML render(...)")]
    [InlineData("el.innerHTML = this.shown;", "innerHTML shown")] // Not private, so a template can change it.
    [InlineData("el.innerHTML = this.changed;", "innerHTML changed")]
    [InlineData("el.innerHTML = ok ? '' : input;", "innerHTML input")]
    [InlineData("el.innerHTML = input ?? '';", "innerHTML input")]
    [InlineData("const html = '<b>' + input; el.innerHTML = html;", "innerHTML html")]
    [InlineData("let html = ''; html += input; el.innerHTML = html;", "innerHTML html")]
    [InlineData("for (const html of list) { el.innerHTML = html; }", "innerHTML html")]
    [InlineData("const { html } = article; el.innerHTML = html;", "innerHTML html")]
    [InlineData("list.forEach(html => el.innerHTML = html);", "innerHTML html")]
    [InlineData("el.innerHTML = this.sanitizer.sanitize(SecurityContext.NONE, input);", "innerHTML sanitizer.sanitize(...)")]
    [InlineData("el.insertAdjacentHTML('beforeend', input);", "insertAdjacentHTML input")]
    [InlineData("this.renderer.setProperty(el, 'innerHTML', input);", "innerHTML input")]
    [InlineData("popup.document.write('<p>', input);", "document.write input")]
    [InlineData("el.innerHTML = translations['secret text'];", "innerHTML translations[...]")]
    public void Html_from_a_value_is_high(string code, string subject)
    {
        var finding = Assert.Single(Scan(code));

        Assert.Equal((Severity.High, subject, 8), (finding.Severity, finding.Subject, finding.Line));
        Assert.EndsWith(", and nothing here cleans it", finding.Message);
    }

    [Theory]
    [InlineData("el.innerHTML = '';")]
    [InlineData("el.innerHTML = `<b>${this.count * 2}</b>`;")]
    [InlineData("el.innerHTML = this.fixed;")]
    [InlineData("el.innerHTML = this.typed;")]
    [InlineData("const html = '<b>x</b>'; el.innerHTML = html\n    this.render(input)")]
    [InlineData("el.innerHTML = DOMPurify.sanitize(input);")]
    [InlineData("el.innerHTML = this.sanitizer.sanitize(SecurityContext.HTML, input) ?? '';")]
    [InlineData("const clean = DOMPurify.sanitize(input); this.sanitizer.bypassSecurityTrustHtml(clean);")]
    [InlineData("if (el.innerHTML === input) { this.text = el.innerHTML; }")]
    [InlineData("el.textContent = input; el.write(input); this.sanitizer.other(input);")]
    [InlineData("// el.innerHTML = input;")]
    [InlineData("const text = 'el.innerHTML = input';")]
    public void Fixed_or_cleaned_html_is_safe(string code) => Assert.Empty(Scan(code));

    [Theory]
    [InlineData("eval(input);", "eval input")]
    [InlineData("window.eval(input);", "eval input")]
    [InlineData("new Function('a', `return ${input}`);", "Function input")]
    [InlineData("eval(DOMPurify.sanitize(input));", "eval DOMPurify.sanitize(...)")]
    [InlineData("eval('1 + 1'); page.eval(input); isFunction(input);", null)]
    public void Value_that_runs_as_code_is_found(string code, string? subject) =>
        Assert.Equal(subject, Scan(code).SingleOrDefault()?.Subject);

    [Theory]
    [InlineData("bypassSecurityTrustResourceUrl(input)", true)]
    [InlineData("bypassSecurityTrustResourceUrl(`https://${input}/embed`)", true)]
    [InlineData("bypassSecurityTrustResourceUrl('https://example.com' + input)", true)] // example.com.evil.test
    [InlineData("bypassSecurityTrustResourceUrl('//' + input)", true)]
    [InlineData("bypassSecurityTrustResourceUrl(`https://www.youtube.com/embed/${input}`)", false)]
    [InlineData("bypassSecurityTrustResourceUrl(`${environment.apiUrl}/files/${input}`)", false)]
    [InlineData("bypassSecurityTrustResourceUrl(`${environment.other}/files/${input}`)", true)]
    [InlineData("bypassSecurityTrustResourceUrl('/files/' + input)", false)]
    [InlineData("bypassSecurityTrustUrl('data:image/png;base64,' + input)", false)]
    [InlineData("bypassSecurityTrustUrl('data:text/html,' + input)", true)]
    [InlineData("bypassSecurityTrustUrl(URL.createObjectURL(file))", false)]
    [InlineData("bypassSecurityTrustUrl(window.URL.createObjectURL(file))", false)]
    public void Address_is_safe_when_its_site_is_fixed(string call, bool isFound)
    {
        _folder.With("src/environments/environment.ts", "export const environment = { apiUrl: 'https://localhost:1/api' };")
            .With("src/environments/environment.prod.ts", "export const environment = { apiUrl: 'https://api.example.com' };");

        Assert.Equal(isFound ? 1 : 0, Scan($"this.sanitizer.{call};").Count);
    }

    [Theory]
    [InlineData("export const TEMPLATE = '<b>x</b>';", 0)]
    [InlineData("export const TEMPLATE = window.name;", 1)]
    [InlineData("export let TEMPLATE = '<b>x</b>';", 1)]
    public void Constant_from_another_file_is_followed(string other, int expected)
    {
        _folder.With("src/other.ts", other);

        Assert.Equal(expected, Scan("el.innerHTML = TEMPLATE;").Count);
    }

    [Fact]
    public void Test_code_is_skipped()
    {
        _folder.With("src/a.spec.ts", "el.innerHTML = input;").With("e2e/b.ts", "eval(input);");

        Assert.Empty(Scan(""));
    }

    private IReadOnlyList<Finding> Scan(string code)
    {
        var result = _folder.With("src/app/page.ts", $$"""
            import { environment, TEMPLATE } from '../other';
            export class Page {
              private readonly fixed = '<b>x</b>';
              private readonly typed: Map<string, string> | string = '<b>x</b>';
              private changed = '';
              shown = '';
              show(el: HTMLElement, input: string, list: string[], article: Article): void {
                {{code}}
              }
              load(): void { this.changed = this.api.text(); }
            }
            """).Scan(new UnsafeHtmlRule());
        Assert.Empty(result.Gaps);
        return result.Findings;
    }
}
