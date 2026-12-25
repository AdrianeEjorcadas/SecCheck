using SecCheck.Rules;
using SecCheck.Rules.Injection;

namespace SecCheck.Tests.Rules;

public sealed class SqlInjectionRuleTests : IDisposable
{
    private readonly TestFolder _folder = new TestFolder().With("App/App.csproj", TestFolder.WebProject);

    public void Dispose() => _folder.Dispose();

    [Theory]
    [InlineData("""Run("SELECT * FROM users WHERE name = '" + name + "'");""")]
    [InlineData("""Run($"SELECT * FROM users WHERE name = '{name}'");""")]
    [InlineData("""Run(string.Format("SELECT * FROM users WHERE name = '{0}'", name));""")]
    [InlineData("""Run(@"select id from users where name = '" + name.Trim() + "'");""")]
    [InlineData("""db.Users.FromSqlRaw($"SELECT * FROM users WHERE name = '{name}'");""")]
    [InlineData("""var sql = "SELECT * FROM users"; if (name != "") sql += " WHERE name = '" + name + "'"; Run(sql);""")]
    [InlineData("""var sql = "SELECT * "; sql += "FROM users "; sql = sql + $"WHERE name = '{name}'"; Run(sql);""")]
    [InlineData("""var filter = "name = '" + name + "'"; Run("SELECT * FROM users WHERE " + filter);""")]
    [InlineData("""Run("SELECT * FROM users ORDER BY " + (name ?? "id"));""")]
    [InlineData("""Run("SELECT * FROM users WHERE name = '" + name.Replace("'", "''") + "'");""")]
    public void Value_in_the_text_is_found_once(string code)
    {
        var finding = Assert.Single(Scan(code));

        Assert.Equal((Severity.High, "Users.Find SELECT users"), (finding.Severity, finding.Subject));
        Assert.StartsWith("Users.Find puts name", finding.Message);
    }

    [Theory]
    [InlineData("""Run("UPDATE users SET name = '" + name + "'");""", "UPDATE users")]
    [InlineData("""Run($"INSERT INTO users(name) VALUES ('{name}')");""", "INSERT users")]
    [InlineData("""Run($"DELETE FROM [dbo].[users] WHERE name = '{name}'");""", "DELETE [dbo].[users]")]
    [InlineData("""Run("EXEC FindUser '" + name + "'");""", "EXEC FindUser")]
    [InlineData("""Run("DELETE FROM " + name);""", "DELETE")]
    [InlineData("""Run($"UPDATE {name} SET active = 0");""", "UPDATE")]
    public void Subject_names_the_command_and_the_table(string code, string expected) =>
        Assert.Equal($"Users.Find {expected}", Assert.Single(Scan(code)).Subject);

    [Theory]
    [InlineData("""Run("SELECT * FROM users WHERE name = @name", name);""")]
    [InlineData("""Run("SELECT * FROM users " + "WHERE name = @name", name);""")]
    [InlineData("""db.Users.FromSql($"SELECT * FROM users WHERE name = {name}");""")]
    [InlineData("""await db.Database.ExecuteSqlAsync($"DELETE FROM users WHERE name = {name}");""")]
    [InlineData("""FormattableString sql = $"SELECT * FROM users WHERE name = {name}"; db.Users.FromSql(sql);""")]
    public void Parameters_are_safe(string code) => Assert.Empty(Scan(code));

    [Theory]
    [InlineData("""Run("SELECT * FROM users WHERE id = " + id);""")]
    [InlineData("""Run($"SELECT * FROM users WHERE id = {(page - 1) * size} AND x = {id.Value}");""")]
    [InlineData("""Run($"SELECT * FROM users WHERE id = {int.Parse(name)} OR id = {Convert.ToInt32(name)}");""")]
    [InlineData("""Run($"SELECT * FROM users WHERE created > '{since.ToString("yyyy-MM-dd")}'");""")]
    [InlineData("""if (int.TryParse(name, out int number)) Run($"SELECT * FROM users WHERE id = {number}");""")]
    [InlineData("""foreach (Guid key in keys) Run($"SELECT * FROM users WHERE id = '{key}'");""")]
    [InlineData("""Run("SELECT * FROM users WHERE id = " + _userId + this.OwnerId);""")]
    public void Numbers_and_dates_are_safe(string code) => Assert.Empty(Scan(code));

    [Theory]
    [InlineData("""Run($"SELECT * FROM {Table} WHERE {nameof(name)} = @name");""")]
    [InlineData("""Run($"SELECT * FROM {Names.Users}");""")]
    [InlineData("""var order = page > 1 ? "id" : "name"; Run("SELECT * FROM users ORDER BY " + order);""")]
    [InlineData("""var order = name switch { "a" => "id", _ => "name" }; Run("SELECT * FROM users ORDER BY " + order);""")]
    [InlineData("""var order = "id"; order = name; order = "x"; Run("SELECT * FROM users");""")]
    [InlineData("""Run($"SELECT * FROM users WHERE id IN ({string.Join(", ", keys.Select((k, i) => $"@p{i}"))})");""")]
    public void Fixed_texts_are_safe(string code) => Assert.Empty(Scan(code));

    [Theory]
    [InlineData("""Run("Select a file from the list, " + name);""")]
    [InlineData("""Run("Update " + name + " settings");""")]
    [InlineData("""Run("Call " + name);""")]
    [InlineData("""logger.LogError("SELECT * FROM users WHERE name = " + name);""")]
    [InlineData("""throw new InvalidOperationException($"SELECT * FROM users failed for {name}");""")]
    public void Other_text_is_not_reported(string code) => Assert.Empty(Scan(code));

    [Fact]
    public void Old_Entity_Framework_does_not_make_parameters()
    {
        const string Code = """db.Database.SqlQuery<User>($"SELECT * FROM users WHERE name = '{name}'");""";

        Assert.Empty(Scan(Code));
        Assert.Single(Scan(Code, "using System.Data.Entity;"));
    }

    [Fact]
    public void Constant_that_is_set_from_outside_is_reported()
    {
        _folder.With("App/Report.cs", """
            class Report(string table)
            {
                private string _order = "id";
                public string Sql => $"SELECT * FROM {table} ORDER BY {_order}";
            }
            """);

        Assert.StartsWith("Report.Sql puts table and _order into", Assert.Single(Scan("")).Message);
    }

    [Fact]
    public void Program_without_a_class_is_checked()
    {
        _folder.With("App/Program.cs", """
            var sql = "SELECT * FROM users";
            sql += " WHERE name = '" + args[0] + "'";
            """);

        var finding = Assert.Single(Scan(""));

        Assert.Equal(("Program SELECT users", 2), (finding.Subject, finding.Line));
        Assert.Contains("puts args[] into", finding.Message);
    }

    [Fact]
    public void Message_never_contains_a_text_from_the_code()
    {
        var finding = Assert.Single(Scan("""Run("SELECT * FROM users WHERE name = " + Decrypt("s3cret") + map["s3cret"]);"""));

        Assert.Contains("puts Decrypt() and map[] into", finding.Message);
        Assert.DoesNotContain("s3cret", finding.Message);
    }

    [Fact]
    public void Test_project_is_low()
    {
        _folder.With("T/T.csproj", TestFolder.TestProject)
            .With("T/Tests.cs", """class Tests { void Clean(string t) => Run($"DELETE FROM {t}"); }""");

        Assert.Equal(Severity.Low, Assert.Single(Scan("")).Severity);
    }

    private IReadOnlyList<Finding> Scan(string code, string start = "") => _folder
        .With("App/Names.cs", """static class Names { public const string Users = "users"; }""")
        .With("App/Users.cs", $$"""
            {{start}}
            class Users
            {
                private const string Table = "users";
                private int _userId;
                public long? OwnerId { get; set; }

                async Task Find(string name, int? id, int page, int size, DateTime since, List<Guid> keys)
                {
                    {{code}}
                }
            }
            """)
        .Scan(new SqlInjectionRule()).Findings;
}
