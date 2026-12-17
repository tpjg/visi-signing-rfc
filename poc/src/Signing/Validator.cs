using System.Security.Cryptography;
using System.Xml;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Visi.Signing;

public sealed record Check(string Code, string Title, bool Passed, string Explanation);

/// <summary>The four results of LTA-9.</summary>
public enum Status { Valid, ValidAtTheTimeOfSigning, Undetermined, Invalid }

public static class StatusText
{
    public static string Text(this Status status) => status == Status.ValidAtTheTimeOfSigning ? "valid at the time of signing" : status.ToString().ToLowerInvariant();
}

public sealed record Report(Message? Message, List<Check> Checks, Status Status, string Explanation, string? Vendor)
{
    public Check? FirstFailure => Checks.Find(c => !c.Passed);
}

/// <summary>Validates a signed message with the checks of section 9.2 and the long-term rules of EN 319 102-1, clause 5.6.</summary>
public static class Validator
{
    private sealed class UndeterminedException(string message) : Exception(message);

    private static readonly Dictionary<string, string> SignatureAlgorithms = new()
    {
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"] = "SHA256withRSA",
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"] = "SHA384withRSA",
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"] = "SHA512withRSA",
    };
    private static readonly Dictionary<string, Func<byte[], byte[]>> Digests = new()
    {
        ["http://www.w3.org/2001/04/xmlenc#sha256"] = SHA256.HashData,
        ["http://www.w3.org/2001/04/xmldsig-more#sha384"] = SHA384.HashData,
        ["http://www.w3.org/2001/04/xmlenc#sha512"] = SHA512.HashData,
    };

    /// <param name="receiving">On receipt, the CRLs must be valid now (CRL-4). In an archive, they must be valid at the time of the timestamp.</param>
    /// <param name="expectedHost">Host of the sender according to the stored PSB (EX-3). Null skips SIG-E07.</param>
    public static Report Validate(byte[] bytes, TrustStore trust, DateTime now, bool receiving = false, string? expectedHost = null)
    {
        Message? message = null;
        Timestamp? signed = null;
        List<X509Certificate>? chain = null;
        VendorRoot? root = null;
        List<Check> checks = [];
        var status = Status.Valid;

        void Run(string code, string title, Func<string> check)
        {
            try { checks.Add(new(code, title, true, check())); }
            catch (Exception e)
            {
                checks.Add(new(code, title, false, e.Message));
                var result = e is UndeterminedException ? Status.Undetermined : Status.Invalid;
                if (status != Status.Invalid) status = result;
            }
        }
        static Exception Fail(string reason) => new InputException(reason);

        Run("SIG-E01", "One signature, directly after the message root", () =>
        {
            message = new Message(bytes);
            return "Found.";
        });
        if (message == null) return new(null, checks, Status.Invalid, checks[0].Explanation, null);

        Run("SIG-E02", "Message signature and both references", () => CheckSignature(message));

        Run("SIG-E03", "Timestamps", () =>
        {
            foreach (var t in message.Timestamps)
            {
                if (message.One("ds:CanonicalizationMethod", t.Element).GetAttribute("Algorithm") != Message.ExcC14n)
                    throw Fail($"The {t.Element.LocalName} of {t.Time:u} does not name exclusive canonicalization (SIG-5).");
                if (!t.Token.TimeStampInfo.GetMessageImprintDigest().SequenceEqual(SHA256.HashData(message.TimestampInput(t.IsArchive, t.Index))))
                    throw Fail($"The {t.Element.LocalName} of {t.Time:u} does not match the content.");
                t.Token.Validate(t.Signer);
                if (t.Time > now.AddMinutes(5)) throw Fail($"The {t.Element.LocalName} is in the future: {t.Time:u}.");
                if (t.Time > now) now = t.Time; // the clock of the service may be slightly ahead
                if (Issuer(t, trust) == null) throw Fail($"{t.Signer.Subject()} is not an accepted timestamp service.");
                if (!t.IsArchive) signed ??= t;
            }
            return signed == null ? throw Fail("There is no signature timestamp.")
                : $"Signed at {signed.Time:u}, according to {Issuer(signed, trust)!.Name}{(Issuer(signed, trust)!.TestOnly ? " (TEST ONLY)" : "")}.";
        });

        Run("SIG-E04", "Chain to a listed vendor root", () =>
        {
            chain = trust.Chain(message.Signer, message);
            root = trust.Roots.Find(r => chain != null && r.Certificate.Equals(chain[^1]));
            if (root == null) { chain = null; throw new UndeterminedException($"{message.Signer.Subject()} has no issuer in the trust repository."); }
            if (signed != null && (signed.Time < root.TrustedFrom || signed.Time >= root.TrustedUntil)) throw Fail($"The root of {root.Vendor} was not trusted on {signed.Time:u}.");
            return string.Join(" ← ", chain!.Select(c => c.Subject()));
        });

        Run("SIG-E05", "Certificates valid at the time of the timestamp", () =>
        {
            if (signed == null) throw new UndeterminedException("Not checked: there is no correct timestamp.");
            foreach (var c in chain ?? [message.Signer])
                if (!c.IsValid(signed.Time)) throw Fail($"{c.Subject()} was valid from {c.NotBefore:u} until {c.NotAfter:u}, not on {signed.Time:u}.");
            return $"The server certificate is valid until {message.Signer.NotAfter:u}.";
        });

        Run("SIG-E06", "No certificate revoked at the time of the timestamp", () =>
        {
            if (signed == null || chain == null) throw new UndeterminedException("Not checked: there is no correct timestamp or no chain.");
            foreach (var crl in message.Crls)
                if (!message.Certificates.Any(c => crl.Value.IsIssuedBy(c.Value)) && !trust.TimestampIssuers.Any(i => crl.Value.IsIssuedBy(new(i.Certificate))))
                    throw Fail("A CRL in the message is damaged, or its issuer is unknown.");
            foreach (var (cert, issuer) in Links(chain).Concat(Links(trust.Chain(signed.Signer, message)!)))
            {
                var latest = Crls(message, trust, cert, issuer, now).Select(c => c.Value).MaxBy(c => c.ThisUpdate);
                if (latest == null || latest.NextUpdate < (receiving ? now : signed.Time))
                    throw new UndeterminedException($"There is no valid CRL for {cert.Subject()}. Hold the message and alert the operator (CRL-4).");
                if (latest.RevokedFrom(cert) is { } revoked && revoked <= signed.Time) throw Fail($"{cert.Subject()} is revoked from {revoked:u}.");
            }
            return "Checked with the latest CRL.";
        });

        if (expectedHost != null) Run("SIG-E07", "Certificate belongs to the sending organisation", () =>
        {
            if (!message.Signer.DnsNames().Any(n => n.Equals(expectedHost, StringComparison.OrdinalIgnoreCase)
                    || n.StartsWith("*.") && expectedHost.IndexOf('.') is > 0 and var dot && n[1..].Equals(expectedHost[dot..], StringComparison.OrdinalIgnoreCase)))
                throw Fail($"The certificate is for {string.Join(", ", message.Signer.DnsNames())}, not for {expectedHost}.");
            if (root == null) throw new UndeterminedException("Not checked: the vendor is unknown.");
            if (trust.KnownHosts.TryGetValue(expectedHost, out var vendor) && vendor != root.Vendor)
                throw Fail($"{expectedHost} belongs to {vendor}, but this certificate comes from {root.Vendor}. An operator must approve the change (EX-4).");
            return $"{expectedHost}, served by {root.Vendor}.";
        });

        if (checks.Find(c => !c.Passed) is { } failure) return new(message, checks, status, $"{failure.Code}: {failure.Explanation}", root?.Vendor);
        if (LongTerm(message, trust, now, signed!, chain!) is { } problem) return new(message, checks, Status.Undetermined, problem, root!.Vendor);
        var ended = chain!.Concat(trust.Chain(signed!.Signer, message)!).FirstOrDefault(c => !c.IsValid(now))?.Subject();
        var later = Links(chain!).FirstOrDefault(l => Crls(message, trust, l.Cert, l.Issuer, now).Any(c => c.Value.RevokedFrom(l.Cert) != null)).Cert?.Subject();
        return ended == null && later == null
            ? new(message, checks, Status.Valid, "Every certificate is still valid.", root!.Vendor)
            : new(message, checks, Status.ValidAtTheTimeOfSigning, $"{ended ?? later} has {(ended != null ? "expired" : "been revoked")} since, but the signature demonstrably existed before that.", root!.Vendor);
    }

    private static string CheckSignature(Message message)
    {
        var info = message.SignedInfo;
        string Algorithm(string path, XmlElement? from = null) => message.One(path, from ?? info).GetAttribute("Algorithm");

        if (Algorithm("ds:CanonicalizationMethod") != Message.ExcC14n) throw new InputException("SignedInfo does not use exclusive canonicalization.");
        var references = message.All("ds:Reference", info).ToDictionary(r => r.GetAttribute("URI"));
        if (references.Count != 2) throw new InputException("The signature does not have exactly two references.");
        foreach (var (uri, target) in new[] { ("#" + Message.SignedData, message.Root), ("#" + message.SignedProperties.GetAttribute("Id"), message.SignedProperties) })
        {
            if (!references.TryGetValue(uri, out var reference)) throw new InputException($"There is no reference to {uri}.");
            if (Algorithm("ds:Transforms/ds:Transform", reference) != Message.ExcC14n || reference.SelectNodes(".//*[local-name() = 'InclusiveNamespaces']")!.Count > 0)
                throw new InputException($"The reference to {uri} uses a transform that is not allowed.");
            if (!Digests.TryGetValue(Algorithm("ds:DigestMethod", reference), out var digest)) throw new InputException("The digest algorithm is not allowed.");
            if (Convert.ToBase64String(digest(Message.C14n(target))) != message.One("ds:DigestValue", reference).InnerText.Trim())
                throw new InputException($"The content of {uri} has changed.");
        }
        if (!SignatureAlgorithms.TryGetValue(Algorithm("ds:SignatureMethod"), out var algorithm)) throw new InputException("The signature algorithm is not allowed.");
        var signer = SignerUtilities.InitSigner(algorithm, false, message.Signer.GetPublicKey(), null);
        signer.BlockUpdate(Message.C14n(info));
        if (!signer.VerifySignature(Convert.FromBase64String(message.One("ds:SignatureValue").InnerText))) throw new InputException("The message signature is not correct.");

        var properties = message.SignedProperties;
        var certificate = message.All(".//xades:SigningCertificateV2/xades:Cert[1]/xades:CertDigest", properties).FirstOrDefault();
        var old = certificate == null;
        certificate ??= message.One(".//xades:SigningCertificate/xades:Cert[1]/xades:CertDigest", properties);
        if (!Digests.TryGetValue(Algorithm("ds:DigestMethod", certificate), out var hash) || Convert.ToBase64String(hash(message.Signer.GetEncoded())) != message.One("ds:DigestValue", certificate).InnerText.Trim())
            throw new InputException("The signed properties name another certificate.");
        return old ? "Correct, but with the older SigningCertificate, which 1.9 does not allow (SIG-4)." : "Correct.";
    }

    /// <summary>
    /// Looks back from now (EN 319 102-1, clause 5.6.3.4). The newest timestamp is checked first. If it holds, everything
    /// before it is proven to have existed at its time. Returns what is missing, or null. Differs from step 5(c) in one way: a timestamp
    /// service need not still publish CRLs for expired certificates, because an archived CRL is enough.
    /// </summary>
    private static string? LongTerm(Message message, TrustStore trust, DateTime now, Timestamp signed, List<X509Certificate> chain)
    {
        List<(int Index, DateTime Time)> proven = [];
        DateTime Existed(int index) => proven.Where(p => p.Index > index).Select(p => p.Time).DefaultIfEmpty(now).Min();
        string? problem = null;

        foreach (var t in message.Timestamps.AsEnumerable().Reverse())
            if (Past(message, trust, now, trust.Chain(t.Signer, message)!, Existed(t.Index), Existed) is { } missing)
                problem ??= $"The {t.Element.LocalName} of {t.Time:u} no longer proves anything. {missing}";
            else if (t.IsArchive) proven.Add((t.Index, t.Time));
            else return Past(message, trust, now, chain, t.Time, Existed);
        return Past(message, trust, now, chain, Existed(signed.Index), Existed) is { } reason ? problem ?? reason : null;
    }

    /// <summary>Past signature validation (clauses 5.6.2.2 and 5.6.2.4) of a signature that demonstrably existed at a certain time.</summary>
    private static string? Past(Message message, TrustStore trust, DateTime now, List<X509Certificate> chain, DateTime existed, Func<int, DateTime> evidenceExisted)
    {
        var control = now;
        DateTime CertificateExisted(X509Certificate cert) => message.Certificates.Where(c => c.Value.Equals(cert)).Select(c => evidenceExisted(c.Index)).DefaultIfEmpty(now).Min();

        foreach (var (cert, issuer) in Links(chain).Reverse())
        {
            var crl = Crls(message, trust, cert, issuer, now).Where(c => c.Value.ThisUpdate <= control && c.Covers(cert)
                && evidenceExisted(c.Index) <= control && CertificateExisted(cert) <= control).Select(c => c.Value).MaxBy(c => c.ThisUpdate);
            if (crl == null) return $"No CRL for {cert.Subject()} demonstrably existed on {control:u}.";
            if (cert.Equals(chain[0]) && !issuer.Equals(chain[^1]) && CertificateExisted(issuer) > issuer.NotAfter)
                return $"{issuer.Subject()} has expired, and nothing proves that it existed before that.";
            if (crl.GetRevokedCertificate(cert.SerialNumber) is { } entry) control = entry.RevocationDate < control ? entry.RevocationDate : control;
            else if (crl.NextUpdate <= control) control = crl.ThisUpdate;
        }
        if (existed > control) return $"{chain[0].Subject()} can be judged until {control:u}, but its signature is proven to exist only from {existed:u}.";
        return chain[0].IsValid(existed) ? null : $"{chain[0].Subject()} expired on {chain[0].NotAfter:u}, and its signature is proven to exist only from {existed:u}.";
    }

    /// <summary>The CRLs in the message and the current one, for which there is no earlier proof than now.</summary>
    private static IEnumerable<Evidence<X509Crl>> Crls(Message message, TrustStore trust, X509Certificate cert, X509Certificate issuer, DateTime now) =>
        message.Crls.Append(new(int.MaxValue, cert.CrlUrl() is { } url ? trust.FetchCrl(url)! : null!))
            .Where(c => c.Value != null && c.Value.ThisUpdate <= now && c.Value.IsIssuedBy(issuer));

    private static bool Covers(this Evidence<X509Crl> crl, X509Certificate cert) => crl.Value.Covers(cert);
    private static IEnumerable<(X509Certificate Cert, X509Certificate Issuer)> Links(List<X509Certificate> chain) => chain.Zip(chain.Skip(1));

    private static TimestampIssuer? Issuer(Timestamp t, TrustStore trust) => trust.TimestampIssuers.Find(i =>
        t.Signer.ChainTo([new(i.Certificate)], []) != null && t.Time >= i.QualifiedFrom && (i.QualifiedUntil == null || t.Time < i.QualifiedUntil));
}
