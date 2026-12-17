using System.Text.Json;
using System.Text.Json.Nodes;
using Org.BouncyCastle.X509;

namespace Visi.Signing;

public sealed record VendorRoot(string Vendor, X509Certificate Certificate, DateTime TrustedFrom, DateTime? TrustedUntil);

/// <summary>What a receiver knows: the trust repository, and which vendor serves which host (EX-4).</summary>
public sealed class TrustStore(string dir)
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(10) };
    private readonly Dictionary<string, byte[]> _fetched = [];
    private readonly string _hosts = Path.Combine(dir, "known-hosts.json");

    /// <summary>Replaces the source of CRLs in tests.</summary>
    public Func<string, byte[]?>? CrlSource { get; set; }

    public List<VendorRoot> Roots => field ??= [.. Directory.GetFiles(Path.Combine(dir, "main/vendors"), "vendor.json", SearchOption.AllDirectories).SelectMany(file =>
    {
        var vendor = JsonNode.Parse(File.ReadAllText(file))!;
        return vendor["roots"]!.AsArray().Select(r => new VendorRoot((string)vendor["id"]!,
            new X509Certificate(File.ReadAllBytes(Path.Combine(Path.GetDirectoryName(file)!, (string)r!["file"]!))),
            r["trustedFrom"]!.GetValue<DateTime>(), r["trustedUntil"]?.GetValue<DateTime>()));
    })];

    public List<TimestampIssuer> TimestampIssuers => field ??= JsonSerializer.Deserialize<List<TimestampIssuer>>(File.ReadAllText(Path.Combine(dir, "main/timestamp-issuers.json")))!;

    /// <summary>The path to a listed vendor root or timestamp issuer, or null.</summary>
    public List<X509Certificate>? Chain(X509Certificate cert, Message message) => cert.ChainTo(
        [.. Roots.Select(r => r.Certificate), .. TimestampIssuers.Select(i => new X509Certificate(i.Certificate))], message.Certificates.Select(c => c.Value));

    /// <summary>Addresses in the trust repository are read from disk. Those of real timestamp services are fetched, once per TrustStore.</summary>
    public X509Crl? FetchCrl(string url)
    {
        byte[]? Read()
        {
            if (!url.StartsWith(Pki.Url)) return _fetched.TryGetValue(url, out var crl) ? crl : _fetched[url] = Http.GetByteArrayAsync(url).GetAwaiter().GetResult();
            var file = Path.Combine(dir, "status", url[Pki.Url.Length..]);
            return File.Exists(file) ? File.ReadAllBytes(file) : null;
        }
        try { return (CrlSource != null ? CrlSource(url) : Read()) is { } der ? new X509Crl(der) : null; }
        catch (Exception e) when (e is HttpRequestException or TaskCanceledException) { return null; }
    }

    public Dictionary<string, string> KnownHosts => File.Exists(_hosts) ? JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(_hosts))! : [];
    public void Remember(string host, string vendor) => File.WriteAllText(_hosts, JsonSerializer.Serialize(new Dictionary<string, string>(KnownHosts) { [host] = vendor }));
}
