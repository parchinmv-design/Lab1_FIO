using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

Console.OutputEncoding = Encoding.UTF8;

if (args.Contains("--self-test"))
{
    RegistrationSelfTests.Run();
    return;
}

Console.WriteLine("Проверка данных пользователя при регистрации");
Console.Write("Логин: ");
var login = Console.ReadLine() ?? string.Empty;
Console.Write("Пароль: ");
var password = ReadPassword();
Console.WriteLine();
Console.Write("Подтверждение пароля: ");
var confirmation = ReadPassword();
Console.WriteLine();

var result = RegistrationValidator.Validate(login, password, confirmation);
Console.WriteLine(result.Success ? "True" : "False");
Console.WriteLine(result.Message);

static string ReadPassword()
{
    var builder = new StringBuilder();

    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            break;
        }

        if (key.Key == ConsoleKey.Backspace)
        {
            if (builder.Length > 0)
            {
                builder.Length--;
                Console.Write("\b \b");
            }

            continue;
        }

        builder.Append(key.KeyChar);
        Console.Write("*");
    }

    return builder.ToString();
}

public sealed record RegistrationResult(bool Success, string Message);

public static class RegistrationValidator
{
    private static readonly HashSet<string> ReservedLogins = new(StringComparer.OrdinalIgnoreCase)
    {
        "admin",
        "root",
        "user",
        "test_user",
        "support",
        "manager",
        "ivan_2024",
        "+7-999-111-2233",
        "demo@example.com"
    };

    private static readonly Regex PhoneRegex = new(@"^\+\d-\d{3}-\d{3}-\d{4}$", RegexOptions.Compiled);
    private static readonly Regex EmailRegex = new(@"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$", RegexOptions.Compiled);
    private static readonly Regex PlainLoginRegex = new(@"^[A-Za-z0-9_]+$", RegexOptions.Compiled);
    private static readonly Regex CyrillicPasswordRegex = new(@"^[\p{IsCyrillic}\d\p{P}\p{S}]+$", RegexOptions.Compiled);

    public static RegistrationResult Validate(string login, string password, string confirmation)
    {
        try
        {
            ValidateLogin(login);
            ValidatePassword(password);
            ValidateConfirmation(password, confirmation);

            var result = new RegistrationResult(true, string.Empty);
            RegistrationLogger.Write(login, password, confirmation, "Успешная регистрация");
            return result;
        }
        catch (Exception exception)
        {
            RegistrationLogger.Write(login, password, confirmation, exception.Message, exception);
            return new RegistrationResult(false, exception.Message);
        }
    }

    private static void ValidateLogin(string login)
    {
        if (string.IsNullOrWhiteSpace(login))
        {
            throw new ArgumentException("Логин не должен быть пустым.");
        }

        if (login.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException("Логин не должен содержать пробельные символы.");
        }

        if (ReservedLogins.Contains(login))
        {
            throw new ArgumentException("Логин уже занят.");
        }

        if (login.StartsWith('+'))
        {
            if (!PhoneRegex.IsMatch(login))
            {
                throw new ArgumentException("Телефон должен быть в формате +x-xxx-xxx-xxxx.");
            }

            return;
        }

        if (login.Contains('@'))
        {
            if (!EmailRegex.IsMatch(login))
            {
                throw new ArgumentException("Электронная почта должна быть в формате xxx@xxx.xxx.");
            }

            return;
        }

        if (login.Length < 5)
        {
            throw new ArgumentException("Строковый логин должен содержать минимум 5 символов.");
        }

        if (!PlainLoginRegex.IsMatch(login))
        {
            throw new ArgumentException("Строковый логин может содержать только латиницу, цифры и знак подчеркивания.");
        }
    }

    private static void ValidatePassword(string password)
    {
        if (string.IsNullOrEmpty(password))
        {
            throw new ArgumentException("Пароль не должен быть пустым.");
        }

        if (password.Length < 7)
        {
            throw new ArgumentException("Пароль должен содержать минимум 7 символов.");
        }

        if (password.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException("Пароль не должен содержать пробельные символы.");
        }

        if (!CyrillicPasswordRegex.IsMatch(password))
        {
            throw new ArgumentException("Пароль может содержать только кириллицу, цифры и спецсимволы.");
        }

        if (!password.Any(ch => IsCyrillic(ch) && char.IsUpper(ch)))
        {
            throw new ArgumentException("Пароль должен содержать минимум одну заглавную кириллическую букву.");
        }

        if (!password.Any(ch => IsCyrillic(ch) && char.IsLower(ch)))
        {
            throw new ArgumentException("Пароль должен содержать минимум одну строчную кириллическую букву.");
        }

        if (!password.Any(char.IsDigit))
        {
            throw new ArgumentException("Пароль должен содержать минимум одну цифру.");
        }

        if (!password.Any(IsSpecial))
        {
            throw new ArgumentException("Пароль должен содержать минимум один спецсимвол.");
        }
    }

    private static void ValidateConfirmation(string password, string confirmation)
    {
        if (string.IsNullOrEmpty(confirmation))
        {
            throw new ArgumentException("Подтверждение пароля не должно быть пустым.");
        }

        if (password != confirmation)
        {
            throw new ArgumentException("Пароль и подтверждение пароля должны совпадать.");
        }
    }

    private static bool IsCyrillic(char ch) => ch >= '\u0400' && ch <= '\u04FF';

    private static bool IsSpecial(char ch) => !char.IsLetterOrDigit(ch);
}

public static class RegistrationLogger
{
    private static readonly string LogDirectory = Path.Combine(AppContext.BaseDirectory, "logs");
    private static readonly string LogPath = Path.Combine(LogDirectory, "registration.log");

    public static void Write(string login, string password, string confirmation, string message, Exception? exception = null)
    {
        Directory.CreateDirectory(LogDirectory);
        var text = new StringBuilder()
            .Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))
            .Append(" | login=")
            .Append(login)
            .Append(" | password=")
            .Append(Mask(password))
            .Append(" | confirmation=")
            .Append(Mask(confirmation))
            .Append(" | ")
            .Append(message);

        if (exception is not null)
        {
            text.AppendLine().Append(exception);
        }

        var line = text.ToString();
        Console.WriteLine(line);
        File.AppendAllText(LogPath, line + Environment.NewLine, Encoding.UTF8);
    }

    public static string Mask(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return $"***{Convert.ToHexString(hash)[..12]}";
    }
}

public static class RegistrationSelfTests
{
    private sealed record Case(string Name, string Login, string Password, string Confirmation, bool Expected);

    public static void Run()
    {
        var cases = new[]
        {
            new Case("Успешная регистрация со строковым логином", "new_user1", "Пароль1!", "Пароль1!", true),
            new Case("Успешная регистрация с телефоном", "+7-913-555-4433", "Тест123!", "Тест123!", true),
            new Case("Успешная регистрация с email", "student@example.com", "Секрет7#", "Секрет7#", true),
            new Case("Пустой логин", "", "Пароль1!", "Пароль1!", false),
            new Case("Занятый логин", "admin", "Пароль1!", "Пароль1!", false),
            new Case("Короткий строковый логин", "usr", "Пароль1!", "Пароль1!", false),
            new Case("Недопустимый символ в логине", "user-name", "Пароль1!", "Пароль1!", false),
            new Case("Неверный телефон", "+7-913-55-4433", "Пароль1!", "Пароль1!", false),
            new Case("Неверный email", "student@example", "Пароль1!", "Пароль1!", false),
            new Case("Короткий пароль", "new_user2", "Па1!", "Па1!", false),
            new Case("Латиница в пароле", "new_user3", "Password1!", "Password1!", false),
            new Case("Нет заглавной буквы", "new_user4", "пароль1!", "пароль1!", false),
            new Case("Нет строчной буквы", "new_user5", "ПАРОЛЬ1!", "ПАРОЛЬ1!", false),
            new Case("Нет цифры", "new_user6", "Пароль!", "Пароль!", false),
            new Case("Нет спецсимвола", "new_user7", "Пароль1", "Пароль1", false),
            new Case("Пароли не совпадают", "new_user8", "Пароль1!", "Пароль2!", false)
        };

        var passed = 0;

        foreach (var testCase in cases)
        {
            var actual = RegistrationValidator.Validate(testCase.Login, testCase.Password, testCase.Confirmation);
            var ok = actual.Success == testCase.Expected;
            passed += ok ? 1 : 0;
            Console.WriteLine($"{(ok ? "PASS" : "FAIL")} | {testCase.Name} | expected={testCase.Expected} actual={actual.Success} | {actual.Message}");
        }

        Console.WriteLine($"Итого: {passed}/{cases.Length} тестов пройдено.");
    }
}
