using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.Cms;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.Utilities.Collections;
using Org.BouncyCastle.X509;
using Attribute = Org.BouncyCastle.Asn1.Cms.Attribute;
using Time = Org.BouncyCastle.Asn1.Cms.Time;

namespace Visi.Signing;

/// <summary>An entry of timestamp-issuers.json (TS-6). The certificate is the one on the national trusted list.</summary>
public sealed record TimestampIssuer(string Name, byte[] Certificate, DateTime QualifiedFrom, DateTime? QualifiedUntil, bool TestOnly);

public sealed class TimestampsUnavailableException(IEnumerable<string> errors) : Exception(string.Join("; ", errors));

/// <summary>An RFC 3161 service. A request contains only a hash.</summary>
public sealed record TimestampService(string Name, bool TestOnly, Func<byte[], Task<byte[]>> Send)
{
    public sealed record RealService(string Name, string Url, DateTime QualifiedFrom, byte[] Issuer);
    public static readonly RealService[] Real = JsonSerializer.Deserialize<RealService[]>(
        typeof(TimestampService).Assembly.GetManifestResourceStream("timestamp-services.json")!, JsonSerializerOptions.Web)!;
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(10) };

    public static IEnumerable<TimestampService> AllReal => Real.Select(s => new TimestampService(s.Name, false, async request =>
    {
        var content = new ByteArrayContent(request) { Headers = { ContentType = new MediaTypeHeaderValue("application/timestamp-query") } };
        var response = await Http.PostAsync(s.Url, content);
        return await response.EnsureSuccessStatusCode().Content.ReadAsByteArrayAsync();
    }));

    /// <summary>
    /// TEST ONLY. Follows the simulated clock and is run by the vendor itself, which TS-2 forbids.
    /// Signs with the newest certificate that is valid.
    /// </summary>
    public static TimestampService LocalTest(Pki pki, SimClock clock) => new("Local test service", true, request =>
    {
        var name = pki.Names.Where(n => n.StartsWith($"{Pki.TestTsa}/tsu") && pki.Certificate(n).IsValid(clock.Now)).MaxBy(n => pki.Certificate(n).NotBefore)
            ?? throw new InvalidOperationException("no test certificate is valid at this time");
        var unit = pki.Load(name);
        var signingTime = new Attribute(CmsAttributes.SigningTime, new DerSet(new Time(clock.Now))); // the default is the real time
        var generator = new TimeStampTokenGenerator(unit.Key, unit.Cert, TspAlgorithms.Sha256, "1.3.6.1.4.1.99999.1", new AttributeTable(new DerSet(signingTime)), null);
        generator.SetCertificates(CollectionUtilities.CreateStore([unit.Cert]));
        var response = new TimeStampResponseGenerator(generator, TspAlgorithms.Allowed)
            .Generate(new TimeStampRequest(request), new BigInteger(1, RandomNumberGenerator.GetBytes(8)), clock.Now);
        return Task.FromResult(response.GetEncoded());
    });

    /// <summary>Returns the token of the first service that answers correctly (TS-7).</summary>
    public static async Task<TimeStampToken> Request(byte[] data, IEnumerable<TimestampService> services)
    {
        List<string> errors = [];
        foreach (var service in services)
            try
            {
                var generator = new TimeStampRequestGenerator();
                generator.SetCertReq(true);
                var request = generator.Generate(TspAlgorithms.Sha256, SHA256.HashData(data), new BigInteger(1, RandomNumberGenerator.GetBytes(8)));
                var response = new TimeStampResponse(await service.Send(request.GetEncoded()));
                response.Validate(request);
                return response.TimeStampToken ?? throw new TspException(response.GetStatusString() ?? "refused");
            }
            catch (Exception e) { errors.Add($"{service.Name}: {e.Message}"); }
        throw new TimestampsUnavailableException(errors);
    }
}
