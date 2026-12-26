# Changelog

What changed for people who use SecCheck, with the newest version first. To get the newest version, see [Update](README.md#update).

## 0.3.0 – 2026-12-26

- A line in the terminal shows what the scan is doing, so that a long scan does not look like a program that hangs.
- Every scan keeps a log in your user folder, with the time of each step and the place where a rule stopped. See [Logs](README.md#logs). `--no-log` turns it off.

## 0.2.0 – 2026-12-26

A project without findings in 0.1.0 can have some now, because this version finds more.

### Finds more

- AUTH001 and AUTH004: endpoints from `Map` and `MapFallback`
- SEC003: C# secrets that are returned from a method or property, converted to bytes, written as `$"..."`, or given to `NetworkCredential`
- Passwords that come after a placeholder in the same text, or after a `${...}` in TypeScript
- Passwords in Redis addresses, such as `redis://:password@host` and `host:6379,password=...`
- SEC004 and SEC005: `.env` files with names such as `prod.env` and `.envrc`

### Fixed

- Links to files were followed, even to a `.env` file or out of the project. No link is followed now.
- A text from C# or TypeScript code that could be a secret was sometimes shown as a name in the report.
- One unusual character in a JSON file stopped several rules for the whole project.
- A token in an old version of a file was lost when the rest of that file could not be read.
- Findings were Low as "only for development" when the code could also run in production, such as with `IsDevelopment() == false`.
- Very long or repeated texts in C# made INJ001 and INJ002 take minutes, or ended the program.

### Says what it did not check

- The report lists the links that it skipped.
- The report lists the files with C# code that an `#if` leaves out.
- A C# file that is nested too deeply is reported by name, with exit code 2. Before, it counted as a file without findings.

## 0.1.0 – 2026-12-25

The first version:

- Secrets in settings, C#, TypeScript, `.env` files and the git history
- Endpoints without a login, unsafe JWT and CORS settings, and login tokens in browser storage
- SQL, commands and HTML that are built from values
- With `--online`: vulnerable NuGet and npm packages, and .NET and Angular versions without security updates
- Reports for the console and as JSON, HTML and SARIF, and accepted findings in `seccheck.json`
