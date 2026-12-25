# SecCheck

A command-line security checker for .NET and Angular projects. It reads source code and git history only: it never runs, builds or changes the project, and it makes no network calls unless you add `--online`.

## Use

```
dotnet run --project src/SecCheck -- <folder>
dotnet run --project src/SecCheck -- <folder> --json report.json --fail-on medium
```

| Option | Meaning |
|---|---|
| `--fail-on` | Lowest severity that gives exit code 1: `critical`, `high` (default), `medium`, `low` or `none` |
| `--online` | Also check NuGet and npm packages, and .NET and Angular versions. Run `dotnet restore` first |
| `--no-history` | Do not look for deleted secrets in the git history |
| `--json` | Also write the report to a JSON file, for scripts |
| `--html` | Also write the report to an HTML file, to read or print |
| `--sarif` | Also write the report to a SARIF 2.1.0 file, for GitHub code scanning and editors |

| Exit code | Meaning |
|---|---|
| 0 | Nothing at or above the threshold |
| 1 | Findings at or above the threshold |
| 2 | Wrong arguments, or an incomplete scan: a rule failed, a file could not be read, or `seccheck.json` is wrong |

To install it as the `seccheck` command:

```
dotnet pack src/SecCheck -o artifacts
dotnet tool install --global SecCheck --add-source artifacts
```

In SARIF, Critical and High both become `error`, Medium becomes `warning` and Low becomes `note`. Ignored findings are left out, because GitHub could show them as open alerts.

## Rules

| Id | Finds | Severity |
|---|---|---|
| SEC001 | Secret with a real value in `appsettings*.json` | Critical if git tracks the file, High outside a git repository, otherwise Medium |
| SEC002 | Known token formats and private keys in text files | Same as SEC001 |
| SEC003 | Secret written in C# or TypeScript | Same as SEC001, but at least High in an Angular app, because every visitor gets the code; Low in C# test projects |
| SEC004 | `.env` file that git tracks or does not ignore | Critical or Medium |
| SEC005 | Secret or `.env` file that is in an old commit, but not in the current files | Critical if it was pushed, otherwise High; Low in C# test projects |
| AUTH001 | Endpoint without a decision about login: no `[Authorize]`, `[AllowAnonymous]` or global policy. Covers controllers and minimal APIs (`MapGet` and similar) | High, or Low for usual public endpoints such as login, and for endpoints that only exist in development |
| AUTH002 | JWT validation switched off | High; Medium for `RequireHttpsMetadata`; Low when only for development or for reading an expired token |
| AUTH003 | CORS open to every website | High with credentials, otherwise Medium; Low when only for development |
| AUTH004 | Public diagnostic endpoint, such as `env-check`, or `MapOpenApi()` outside development | High; Low for `MapOpenApi()` and when only for development |
| AUTH005 | Login token or password that TypeScript keeps in `localStorage` or `sessionStorage` | Medium |
| AUTH006 | Interceptor that adds the login token to requests for any site | Low |
| INJ001 | SQL whose text contains a value, instead of a parameter | High, but Low in test projects |
| INJ002 | Command whose text contains a value | High for a shell such as `cmd` or `bash`, Medium for the argument text of another program; Low in test projects |
| INJ003 | TypeScript that puts a value into HTML past Angular's protection (`bypassSecurityTrust...`, `innerHTML =`), or runs it as code (`eval`) | High |
| PKG001 | NuGet package with a known vulnerability, also when another package brings it in. Needs `--online` | From the advisory, but Low in test projects |
| PKG002 | .NET version without security updates. Needs `--online` | Medium, but Low in test projects |
| PKG003 | npm package with a known vulnerability, also when another package brings it in. Needs `--online` | From the advisory, but Low when only used for development |
| PKG004 | Angular version without security updates. Needs `--online` | Medium |

Reports never contain the value of a secret, and `.env` files are never opened.

## How the git history is checked

SEC005 uses the same checks as SEC001, SEC002 and SEC003 on every old version of every file: on all branches and tags, and in the latest stash. It compares values in memory and never writes them anywhere. A value that is still in the current files is left to the other rules.

- Change the secret at its provider. Then ignore the finding, with the change as the reason. The subject contains the commit, such as `Smtp:Password in 1a2b3c4`, so a new leak with the same name is still reported.
- "Pushed" means that a remote branch on your computer has the commit. SecCheck does not ask the remote.
- `.env` files are found by name, and their old versions are not read either.
- Deleted branches, older stashes, forks and commit messages are not checked.
- Many build servers copy only the newest commit. The report says so. In GitHub Actions, set `fetch-depth: 0` to get everything, also because the commit in the subject can be a different one otherwise.

## How minimal endpoints are judged

- A login counts on the endpoint, on its handler, on a group around it, or where the method that adds the endpoint is called. If that method is called twice, the least protected call counts.
- `MapControllers().RequireAuthorization()` and a global `AuthorizeFilter` only protect controllers. A fallback policy protects both.
- `MapHub`, `MapIdentityApi` and similar add endpoints from a package. When nothing in your code protects them, they are listed under "Not checked".

## How the injection rules decide

INJ001 looks for SQL text and not for database calls, because the text is often built in one method and run by another. Both rules follow variables inside one method, and constants in the whole project.

- They cannot see who controls a value, so some findings are harmless, such as a date that your own method returns as text. A parameter is still the better choice there.
- Fixed texts, and values that are visibly a number, a date or a `Guid`, are not reported. Neither are the EF Core methods that make parameters, such as `FromSql($"...")`.
- SQL that is built with `StringBuilder` or across several methods is not found.

## How TypeScript is judged

SecCheck splits TypeScript into words, texts and symbols, but does not know types or which part of a file a name belongs to. If a name is a fixed text in one method and a parameter in another, it counts as a value that can change.

- INJ003 follows variables, private and readonly fields, and exported constants. A value that went through `sanitize` is safe as HTML, and an address is safe when a fixed site comes before the value. It cannot see who controls a value, so some findings are harmless.
- `[innerHTML]` in a template is not reported, because Angular cleans it.
- AUTH005 goes by the name of the key or the value. When it cannot see the key, the place is listed under "Not checked".
- AUTH006 needs a condition that names the addresses that get the token, such as `req.url.startsWith(apiUrl)`. A list of addresses to skip is not enough. It is Low because nothing leaks until the app calls another site. When it cannot follow the condition, the place is listed under "Not checked".
- SEC003 leaves out public keys that start with `pk_` or `pk.`, and names of tokens whose value contains the word "token", because that is usually the name of a place to store one.
- Test code (`.spec.ts`, `.test.ts`, and the folders `e2e`, `cypress` and `playwright`) is skipped, because it never reaches a browser of a user. SEC002 still checks it.
- Routes without a guard are not reported. A guard only hides a page; the API must check access, which AUTH001 looks at.

## What `--online` does

| Check | Source | What it sends |
|---|---|---|
| NuGet packages | List of vulnerabilities from nuget.org, compared on your computer | Nothing about the project |
| .NET versions | List of support dates from Microsoft | Nothing about the project |
| npm packages | `npm audit`, because npm has no list to download | **Names and versions of your npm packages**, to npmjs.org |
| Angular versions | List of support dates from endoflife.date, a community site | Nothing about the project |

If one of them fails, the exit code is 2.

- Packages that come with other packages are only known after `dotnet restore`. SecCheck reads the result, `obj/project.assets.json`, and does not run any command itself, because that would also run code from the scanned project. Without a current restore it checks only the packages in the project file, and says so.
- Some old packages, such as `System.Net.Http` 4.3.0, are vulnerable on paper, but .NET uses its own newer copy. These are listed under "Not checked" instead. This needs the .NET SDK.
- The project's own package sources are not asked, so vulnerabilities in private packages are not found.
- `npm audit` runs in a temporary folder with a lock file that holds only names and versions, so it never sees your project or its `.npmrc`. Packages that `package-lock.json` says are from somewhere else than npmjs.org are left out, and the report says how many.
- npm packages need a `package-lock.json` from npm 7 or newer. Yarn and pnpm lock files are not read.

## Ignore a finding

Some findings are on purpose. Put a `seccheck.json` in the folder that you scan, and commit it, so that a reason is reviewed like code:

```json
{
  "ignore": [
    {
      "rule": "AUTH001",
      "file": "App/Controllers/AuthController.cs",
      "subject": "AuthController.Login",
      "reason": "Public on purpose: this is the login endpoint"
    }
  ]
}
```

- All four fields are required. The report shows the first three: the rule, the path before the line number, and the subject after it.
- Ignored findings do not count for the exit code, but every report still lists them with their reason.
- If anything in the file is wrong, nothing is ignored and the exit code is 2.
- An entry that matches nothing is listed under "Not checked", so that you can remove it.
- One entry covers every finding with the same rule, file and subject, also when its severity later changes. An ignored secret stays ignored if git starts to track its file.

## Limits

Every report ends with what was **not** checked. "No findings" does not prove that an app is secure. The biggest gap is logic, such as user B reading user A's record: that needs a person or an integration test.

Not checked yet: the older `packages.config` format, passwords in YAML and Docker files, unsafe file paths, redirects and deserialization, JavaScript files, and login tokens in cookies that a script can read.

## Add a rule

1. Write a class that implements `IRule` in `src/SecCheck/Rules/`. Never put a secret's value in the subject or the message, and keep the subject stable, because ignore files contain it.
2. Add it to `RuleSet.Create`.
3. Test a vulnerable case, a safe case and a case that only looks vulnerable. `TestFolder` creates the project to scan.
