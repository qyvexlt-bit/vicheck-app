using System.Net.Http.Json;
using System.Reflection;

namespace VicheckScanner;

record Rule(string Type, string Value, string Severity);
record StartResponse(string Token, List<Rule> Rules, string? Game = null);
record Finding(string Category, string Severity, string Title, string Detail, DateTimeOffset? Time, string? Sha256 = null);

static class Api
{
    static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    static Uri Url(string path)
    {
        var root = typeof(Api).Assembly.GetCustomAttributes<AssemblyMetadataAttribute>()
            .First(a => a.Key == "BaseUrl").Value!;
        var uri = new Uri(root.TrimEnd('/') + path);
        return uri.Scheme == Uri.UriSchemeHttps ? uri : throw new InvalidOperationException("HTTPS is required.");
    }

    public static async Task<StartResponse> Start(string code)
    {
        using var res = await Http.PostAsJsonAsync(Url("/api/agent/start"), new { code, games = true });
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadFromJsonAsync<StartResponse>() ?? throw new InvalidDataException("Empty response.");
    }

    public static async Task Result(string token, object system, List<Finding> findings)
    {
        using var res = await Http.PostAsJsonAsync(Url("/api/agent/result"), new { token, system, findings });
        res.EnsureSuccessStatusCode();
    }
}
