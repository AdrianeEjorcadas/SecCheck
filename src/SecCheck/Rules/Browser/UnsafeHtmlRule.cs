using System.Text.RegularExpressions;
using SecCheck.Scanning;

namespace SecCheck.Rules.Browser;

public sealed partial class UnsafeHtmlRule : IRule
{
    private enum Kind { Html, Address, Frame, Script }

    /// <summary>Methods that take HTML, code or an address, and the number of the argument that holds it.</summary>
    private static readonly Dictionary<string, (Kind Kind, int Argument)> Methods = new()
    {
        ["bypassSecurityTrustHtml"] = (Kind.Html, 0),
        ["bypassSecurityTrustStyle"] = (Kind.Html, 0),
        ["bypassSecurityTrustUrl"] = (Kind.Address, 0),
        ["bypassSecurityTrustResourceUrl"] = (Kind.Frame, 0),
        ["bypassSecurityTrustScript"] = (Kind.Script, 0),
        ["insertAdjacentHTML"] = (Kind.Html, 1),
        ["createContextualFragment"] = (Kind.Html, 0),
        ["setHTMLUnsafe"] = (Kind.Html, 0)
    };

    private static readonly HashSet<string> Properties = ["innerHTML", "outerHTML", "srcdoc"];

    public RuleInfo Info { get; } = new(
        "INJ003",
        "HTML or code built from a value",
        "A value with <script> or onerror= in it then runs in the browser of everyone who sees it, and can do everything that "
            + "user can do. This is called cross-site scripting (XSS).",
        "Show text with {{ value }}, and HTML with [innerHTML], which Angular cleans. If you must use the methods that skip "
            + "Angular, clean the value first, for example with DOMPurify.sanitize. Never run a value as code.");

    public IEnumerable<Finding> Check(ScanContext context)
    {
        var values = new ScriptValues(context);
        return
            from file in context.TypeScriptFiles
            where !file.IsTestCode
            from use in FindUses(file.Tokens)
            let open = values.Read(file, use.Value) is var value && !IsSafe(use.Kind, value) ? value.OpenValues : []
            let unsafeValues = open.Where(v => !v.IsCleaned || use.Kind is Kind.Script or Kind.Frame).Select(v => v.Name).Distinct().ToList()
            where unsafeValues.Count > 0
            select new Finding(
                Info, Severity.High, file.File, use.Line, $"{use.Name} {unsafeValues[0]}",
                Describe(use.Kind, use.Name, string.Join(" and ", unsafeValues)));
    }

    private static string Describe(Kind kind, string name, string values) => kind switch
    {
        Kind.Script => $"{name} runs {values} as code",
        Kind.Address or Kind.Frame => $"{name} gets {values} without a fixed site before it",
        _ => $"{name} gets {values}, and nothing here cleans it"
    };

    private static bool IsSafe(Kind kind, ScriptValue value) => kind switch
    {
        Kind.Address => FixedSite().IsMatch(value.Text)
            || value.OpenValues.All(v => v.Name is "URL.createObjectURL(...)" or "window.URL.createObjectURL(...)"),
        Kind.Frame => FixedSite().IsMatch(value.Text),
        _ => false
    };

    private static IEnumerable<(Kind Kind, string Name, int Line, CodeRange Value)> FindUses(IReadOnlyList<TypeScriptToken> tokens)
    {
        for (var i = 0; i < tokens.Count - 1; i++)
        {
            var token = tokens[i];
            if (token.Kind != TokenKind.Name)
                continue;

            var isMember = i > 0 && tokens[i - 1].Value is "." or "?.";
            if (isMember && Properties.Contains(token.Value) && (tokens[i + 1].IsSymbol("=") || tokens[i + 1].IsSymbol("+=")))
            {
                yield return (Kind.Html, token.Value, token.Line, tokens.ValueAt(i + 2));
                continue;
            }

            if (!tokens[i + 1].IsSymbol("("))
                continue;

            var arguments = tokens.Arguments(i + 1);
            if (isMember && Methods.TryGetValue(token.Value, out var method) && arguments.Count > method.Argument)
                yield return (method.Kind, token.Value, token.Line, arguments[method.Argument]);

            // renderer.setProperty(element, 'innerHTML', value)
            else if (isMember && token.Value == "setProperty" && arguments is [_, { Length: 1 } property, var given]
                && Properties.Contains(tokens[property.Start].Value))
                yield return (Kind.Html, tokens[property.Start].Value, token.Line, given);

            else if (isMember && token.Value is "write" or "writeln" && tokens[i - 2].IsName("document"))
            {
                foreach (var argument in arguments)
                    yield return (Kind.Html, $"document.{token.Value}", token.Line, argument);
            }

            else if (IsCodeRunner(tokens, i, isMember) && arguments.Count > 0)
                yield return (Kind.Script, token.Value, token.Line, arguments[^1]);
        }
    }

    /// <summary>True for <c>eval(...)</c> and <c>new Function(...)</c>, but not for a method that is called eval.</summary>
    private static bool IsCodeRunner(IReadOnlyList<TypeScriptToken> tokens, int index, bool isMember) => tokens[index].Value switch
    {
        "eval" => !isMember || tokens[index - 2].Value is "window" or "globalThis",
        "Function" => index > 0 && tokens[index - 1].IsName("new"),
        _ => false
    };

    /// <summary>
    /// The start decides where an address goes: a fixed site, a path on the own site, or a picture. A value after it
    /// cannot turn it into javascript:.
    /// </summary>
    [GeneratedRegex(@"^(https?://[^/\0?#\\@]+[/?#]|/[^/\0\\]|data:image/(png|jpe?g|gif|webp);)", RegexOptions.IgnoreCase)]
    private static partial Regex FixedSite();
}
