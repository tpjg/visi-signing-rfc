using System.Security.Cryptography;
using System.Text.Json;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace Visi.Signing;

public sealed record Identity(X509Certificate Cert, AsymmetricKeyParameter Key);

/// <summary>
/// The test PKI on disk: two vendors and a test timestamp service. Keys are ordinary files, which is only
/// acceptable in a proof of concept (PKI-2, PKI-3).
/// <code>
/// keys/vendor-a/{root-1,issuing-1,server}.{key,cer}
/// trust/main/vendors/vendor-a/{vendor.json,root-1.cer}    approved by people
/// trust/status/vendor-a/{issuing-1.cer,issuing-1.crl,root-1.crl}    checked by machine
/// </code>
/// </summary>
public sealed class Pki(string dir, SimClock clock)
{
    public const string Url = "http://localhost:5080/trust/";
    public const string DocumentSigning = "1.3.6.1.5.5.7.3.36", TimeStamping = "1.3.6.1.5.5.7.3.8"; // RFC 9336, RFC 3161
    public const string ExpiredCertsOnCrl = "2.5.29.60";
    public const string TestTsa = "test-tsa";
    public static readonly string[] Vendors = ["vendor-a", "vendor-b"];

    /// <summary>Start and end of the test timestamp certificates, in years after the start: figure 3 of the proposal.</summary>
    public static readonly (double From, double To)[] TimestampPeriods = [(0, 1.5), (0.4, 7.5), (1.2, 9), (8, 17), (16, 25)];

    /// <summary>Whether the CRLs of a CA have expiredCertsOnCRL. Tests switch it off, because two of the three real timestamp services do not have it.</summary>
    public Func<string, bool> StatesExpiredCerts { get; set; } = _ => true;

    public string Trust => Path.Combine(dir, "trust");
    public static string Host(string vendor) => $"visi.{vendor}.example";

    public static Pki Create(string dir, SimClock clock, DateTime start, (double From, double To)[]? timestampPeriods = null)
    {
        foreach (var sub in new[] { "keys", "trust" })
            if (Directory.Exists(Path.Combine(dir, sub))) Directory.Delete(Path.Combine(dir, sub), true);
        var pki = new Pki(dir, clock);
        foreach (var vendor in Vendors)
        {
            var root = pki.IssueCa($"{vendor}/root-1", null, start, 20, 4096);
            pki.IssueCa($"{vendor}/issuing-1", $"{vendor}/root-1", start, 10, 3072);
            pki.IssueServer(vendor, Host(vendor), start, start.AddMonths(13));
            Write(Path.Combine(pki.Trust, "main/vendors", vendor, "root-1.cer"), root.GetEncoded());
            Write(Path.Combine(pki.Trust, "main/vendors", vendor, "vendor.json"), JsonSerializer.SerializeToUtf8Bytes(new
            {
                id = vendor, name = Name(vendor),
                securityContact = new { email = $"security@{vendor}.example", phone = "+31 …" },
                roots = new[] { new { file = "root-1.cer", sha256 = Convert.ToHexStringLower(SHA256.HashData(root.GetEncoded())), trustedFrom = start, trustedUntil = (DateTime?)null, reason = (string?)null } },
                legacyServerCertificates = Array.Empty<string>()
            }, new JsonSerializerOptions { WriteIndented = true }));
        }
        var tsa = pki.IssueCa($"{TestTsa}/issuing-1", null, start, 30, 4096);
        var number = 0;
        foreach (var (from, to) in timestampPeriods ?? TimestampPeriods)
            pki.Issue($"{TestTsa}/tsu-{++number}", $"CN=TEST ONLY timestamp unit {number}", $"{TestTsa}/issuing-1",
                start.AddDays(from * 365), start.AddDays(to * 365), 3072, TimeStamping);
        var issuers = TimestampService.Real.Select(s => new TimestampIssuer(s.Name, s.Issuer, s.QualifiedFrom, null, false))
            .Append(new TimestampIssuer("Local test service", tsa.GetEncoded(), start, null, true));
        Write(Path.Combine(pki.Trust, "main/timestamp-issuers.json"), JsonSerializer.SerializeToUtf8Bytes(issuers, new JsonSerializerOptions { WriteIndented = true }));
        pki.PublishDue();
        return pki;
    }

    public Identity Load(string name)
    {
        using var rsa = RSA.Create();
        rsa.ImportFromPem(File.ReadAllText(KeyFile(name, "key")));
        return new(Certificate(name), PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey()));
    }

    public X509Certificate Certificate(string name) => new(File.ReadAllBytes(KeyFile(name, "cer")));

    /// <summary>All certificates, as "vendor-a/root-1".</summary>
    public IEnumerable<string> Names => Directory.GetFiles(Path.Combine(dir, "keys"), "*.cer", SearchOption.AllDirectories)
        .Select(f => Path.ChangeExtension(Path.GetRelativePath(Path.Combine(dir, "keys"), f), null).Replace('\\', '/')).Order();

    public X509Certificate IssueServer(string vendor, string host, DateTime from, DateTime to, string file = "server") =>
        Issue($"{vendor}/{file}", $"CN={host}, O=Customer of {Name(vendor)}, C=NL", $"{vendor}/issuing-1", from, to, 3072, DocumentSigning, host);

    private X509Certificate IssueCa(string name, string? issuer, DateTime from, int years, int bits) =>
        Issue(name, $"CN={(name.StartsWith(TestTsa) ? "TEST ONLY timestamp" : issuer == null ? "Root" : "Issuing")} CA 1, O={Name(name.Split('/')[0])}, C=NL",
            issuer, from, from.AddYears(years), bits, null, pathLength: issuer == null && !name.StartsWith(TestTsa) ? 1 : 0);

    /// <summary>Creates a key and a certificate according to the certificate profiles table (PKI-5).</summary>
    private X509Certificate Issue(string name, string subject, string? issuer, DateTime from, DateTime to, int bits,
        string? usage, string? host = null, int pathLength = 0)
    {
        using var rsa = RSA.Create(bits);
        Write(KeyFile(name, "key"), System.Text.Encoding.ASCII.GetBytes(rsa.ExportPkcs8PrivateKeyPem()));
        var key = PublicKeyFactory.CreateKey(rsa.ExportSubjectPublicKeyInfo());
        var ca = issuer == null ? new Identity(null!, PrivateKeyFactory.CreateKey(rsa.ExportPkcs8PrivateKey())) : Load(issuer);

        var g = new X509V3CertificateGenerator();
        g.SetSerialNumber(new BigInteger(1, RandomNumberGenerator.GetBytes(16)));
        g.SetSubjectDN(new X509Name(subject));
        g.SetIssuerDN(ca.Cert?.SubjectDN ?? new X509Name(subject));
        g.SetNotBefore(from);
        g.SetNotAfter(to);
        g.SetPublicKey(key);
        g.AddExtension(X509Extensions.BasicConstraints, true, usage == null ? new BasicConstraints(pathLength) : new BasicConstraints(false));
        g.AddExtension(X509Extensions.KeyUsage, true, new KeyUsage(usage == null ? KeyUsage.KeyCertSign | KeyUsage.CrlSign : KeyUsage.DigitalSignature));
        if (usage != null) g.AddExtension(X509Extensions.ExtendedKeyUsage, usage == TimeStamping, new ExtendedKeyUsage([new DerObjectIdentifier(usage)]));
        if (host != null) g.AddExtension(X509Extensions.SubjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.DnsName, host)));
        g.AddExtension(X509Extensions.SubjectKeyIdentifier, false, X509ExtensionUtilities.CreateSubjectKeyIdentifier(key));
        if (issuer != null)
        {
            g.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(ca.Cert!));
            var address = new GeneralNames(new GeneralName(GeneralName.UniformResourceIdentifier, $"{Url}{issuer}.crl"));
            g.AddExtension(X509Extensions.CrlDistributionPoints, false, new CrlDistPoint([new DistributionPoint(new DistributionPointName(address), null, null)]));
        }
        var cert = g.Generate(new Asn1SignatureFactory("SHA256WITHRSA", ca.Key));
        Write(KeyFile(name, "cer"), cert.GetEncoded());
        if (name.Contains("issuing")) Write(Path.Combine(Trust, "status", $"{name}.cer"), cert.GetEncoded());
        return cert;
    }

    /// <summary>
    /// Publishes a new CRL, optionally with one more revoked certificate (CRL-1). Earlier entries are always kept,
    /// also after the certificate expires, and expiredCertsOnCRL says so (CRL-2).
    /// </summary>
    public X509Crl PublishCrl(string ca, X509Certificate? revoke = null, int reason = CrlReason.Unspecified, DateTime? invalidity = null)
    {
        var issuer = Load(ca);
        var file = Path.Combine(Trust, "status", $"{ca}.crl");
        var previous = File.Exists(file) ? new X509Crl(File.ReadAllBytes(file)) : null;
        var now = clock.Now;

        var g = new X509V2CrlGenerator();
        g.SetIssuerDN(issuer.Cert.SubjectDN);
        g.SetThisUpdate(now);
        g.SetNextUpdate(IsRoot(ca) ? now.AddMonths(12) : now.AddDays(14));
        if (previous != null) g.AddCrl(previous);
        if (revoke != null) g.AddCrlEntry(revoke.SerialNumber, now, reason, invalidity ?? now);
        g.AddExtension(X509Extensions.AuthorityKeyIdentifier, false, X509ExtensionUtilities.CreateAuthorityKeyIdentifier(issuer.Cert));
        g.AddExtension(X509Extensions.CrlNumber, false, new CrlNumber(previous.Number().Add(BigInteger.One)));
        if (StatesExpiredCerts(ca)) g.AddExtension(new DerObjectIdentifier(ExpiredCertsOnCrl), false, new DerGeneralizedTime(issuer.Cert.NotBefore));
        var crl = g.Generate(new Asn1SignatureFactory("SHA256WITHRSA", issuer.Key));
        Write(file, crl.GetEncoded());
        return crl;
    }

    /// <summary>What every vendor does on a schedule: weekly for an issuing CA, every six months for a root.</summary>
    public void PublishDue()
    {
        foreach (var ca in Names.Where(n => Certificate(n).GetBasicConstraints() >= 0 && Certificate(n).NotAfter > clock.Now))
        {
            var file = Path.Combine(Trust, "status", $"{ca}.crl");
            if (!File.Exists(file) || new X509Crl(File.ReadAllBytes(file)).ThisUpdate <= (IsRoot(ca) ? clock.Now.AddMonths(-6) : clock.Now.AddDays(-7)))
                PublishCrl(ca);
        }
    }

    private string KeyFile(string name, string extension) => Path.Combine(dir, "keys", $"{name}.{extension}");
    private static bool IsRoot(string ca) => ca.Contains("root");
    private static string Name(string vendor) => vendor switch { "vendor-a" => "Vendor A B.V.", "vendor-b" => "Vendor B B.V.", _ => "Proof of concept" };

    private static void Write(string path, byte[] content)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
    }
}
