# 📌 SecCheck

> A command-line security checker for .NET and Angular projects. It reads source code and git history only: it never runs, builds or changes the project, and it makes no network calls unless you add `--online`.

## 📖 Table of Contents

- [🚀 Features](#-features)
- [🔧 Installation](#-installation)
- [💻 Usage](#-usage)
- [⚠ Limits](#-limits)
- [💡 Contributing](#-contributing)
- [📜 License](#-license)
- [📩 Contact](#-contact)

---

## 🚀 Features

✔️ **Secrets** – Finds passwords, tokens and private keys in settings, C# and TypeScript, and `.env` files that git tracks or does not ignore\
✔️ **Git history** – Finds secrets that were deleted, but are still in an old commit\
✔️ **Login and access** – Finds endpoints without a login, JWT validation that is switched off, open CORS, and login tokens in browser storage\
✔️ **Injection** – Finds SQL, commands and HTML that are built from values\
✔️ **Outdated packages** – With `--online`, finds vulnerable NuGet and npm packages, and .NET and Angular versions without security updates\
✔️ **Reports** – Writes to the console, JSON, HTML and SARIF, for GitHub code scanning\
✔️ **Accepted findings** – Ignores a finding only with a written reason, and still lists it in every report

Reports never contain the value of a secret, and `.env` files are never opened.

[How SecCheck decides](docs/rules.md) lists all 18 rules with their severity, and explains what each one can and cannot see.

---

## 🔧 Installation

You need:

- The [.NET 10 SDK](https://dotnet.microsoft.com/download)
- Git, to see which files are tracked and to check the history
- npm, only to check npm packages with `--online`

In the folder of this repository, build the package and install it as the `seccheck` command:

```
dotnet pack src/SecCheck -o artifacts
dotnet tool install --global SecCheck --add-source artifacts
```

To try it without installing, write `dotnet run --project src/SecCheck --` instead of `seccheck` in the examples below.

### Update

An old copy misses what newer versions find, and its report cannot tell you. To replace it:

```
git pull
dotnet pack src/SecCheck -o artifacts
dotnet tool uninstall --global SecCheck
dotnet tool install --global SecCheck --add-source artifacts
```

`dotnet tool update` is not enough: it keeps the old copy when the version number is the same. `seccheck --version` shows the version and the commit that you have, and the [changelog](CHANGELOG.md) lists what changed.

---

## 💻 Usage

```
seccheck <folder>
seccheck <folder> --json report.json --fail-on medium
```

During a scan, one line shows the current step, and for a long step also its seconds. It disappears before the report, and it is only shown in a terminal, so it never ends up in a file or a build log:

```
Checking 12/18  INJ001 SQL built from text  5 s
```

Each finding shows the place, the reason and the fix. This is a shortened report:

```
[HIGH] AUTH001 Endpoint without a decision about login
  Controllers/OrdersController.cs:9  OrdersController.Get
    GET "{id}" (OrdersController.Get) is open to everyone
  Why: ASP.NET Core leaves an endpoint open to everyone unless something says otherwise.
  Fix: Require a login everywhere with SetFallbackPolicy(...), and mark only the public endpoints with [AllowAnonymous] ...

Found: 1 high.
```

### Options

| Option | Meaning |
|---|---|
| `--fail-on` | Lowest severity that gives exit code 1: `critical`, `high` (default), `medium`, `low` or `none` |
| `--online` | Also check NuGet and npm packages, and .NET and Angular versions. Run `dotnet restore` first |
| `--no-history` | Do not look for deleted secrets in the git history |
| `--json` | Also write the report to a JSON file, for scripts |
| `--html` | Also write the report to an HTML file, to read or print |
| `--sarif` | Also write the report to a SARIF 2.1.0 file, for GitHub code scanning and editors |
| `--no-log` | Do not keep a [log](#logs) of this run |

`--online` sends the **names and versions of your npm packages** to npmjs.org. The other online checks send nothing about the project. See [what `--online` does](docs/rules.md#what---online-does).

In SARIF, Critical and High both become `error`, Medium becomes `warning` and Low becomes `note`. Ignored findings are left out, because GitHub could show them as open alerts.

### Exit codes

| Exit code | Meaning |
|---|---|
| 0 | Nothing at or above the threshold |
| 1 | Findings at or above the threshold |
| 2 | Wrong arguments, or an incomplete scan: a rule failed, a file could not be read or is nested too deeply, or `seccheck.json` is wrong |

### Logs

Every scan keeps a log in your user folder, never in the scanned project. Look there when a scan is slow, stops or hangs: each step has its time in seconds, and the last line shows where it was.

| System | Folder |
|---|---|
| Windows | `%LOCALAPPDATA%\SecCheck\logs` |
| Linux | `~/.local/share/SecCheck/logs` |

```
   1.902  INJ001 started (12/18)
   2.114  INJ001 finished, findings: 3
   2.115  INJ002 started (13/18)
   2.120  FAILED: Rule INJ002 stopped with NullReferenceException
   2.120  Error: NullReferenceException
            at BuiltText.PartsOf (BuiltText.cs:120)
```

- Only the newest 10 logs stay. When the exit code is 2, SecCheck also shows the path of the log.
- A log never contains secrets or text from your files, but it does contain **names of your files and projects**. Look through it before you share it.
- If the log cannot be written, you get a warning. The report and the exit code stay the same.

### Ignore a finding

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

---

## ⚠ Limits

Every report ends with what was **not** checked. "No findings" does not prove that an app is secure. The biggest gap is logic, such as user B reading user A's record: that needs a person or an integration test.

Symbolic links and junctions are not followed, because they can lead to a `.env` file or out of the project. The report lists the ones it skipped. To check what is behind a link, scan that folder itself.

C# code inside an `#if` is only checked when its condition is true without any symbols, so code for `DEBUG` or `NET10_0` is left out. The report lists the files with such code. Only the search for known token formats still covers it.

C# code with more than 500 open brackets inside each other, or with extremely long expressions, is too deep for the parser. The report names such a file and the exit code is 2. The search for known token formats still covers it.

Not checked yet: the older `packages.config` format, passwords in YAML and Docker files, unsafe file paths, redirects and deserialization, JavaScript files, and login tokens in cookies that a script can read.

---

## 💡 Contributing

Work on a branch, and run the build and the tests before you open a pull request:

```
dotnet build
dotnet test
```

To add a rule:

1. Write a class that implements `IRule` in `src/SecCheck/Rules/`. Never put a secret's value in the subject or the message, and keep the subject stable, because ignore files contain it.
2. Add it to `RuleSet.Create`.
3. Test a vulnerable case, a safe case and a case that only looks vulnerable. `TestFolder` creates the project to scan.
4. Describe it in the table in [docs/rules.md](docs/rules.md#rules).

If people who use SecCheck will notice your change, add a line to the [changelog](CHANGELOG.md). When the newest version there is already in use, raise `<Version>` in `src/SecCheck/SecCheck.csproj` and start a new section for it.

---

## 📜 License

SecCheck is available under the [MIT License](LICENSE).

---

## 📩 Contact

For a question, a bug or a wrong finding, open an issue in this GitHub repository. Never paste a real secret into an issue: the rule id and a made-up example are enough. If a rule stopped, the part of the [log](#logs) with the error helps most.
