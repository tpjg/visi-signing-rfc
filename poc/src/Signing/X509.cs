using System.Collections.Concurrent;
using Org.BouncyCastle.Asn1;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.X509;
using Org.BouncyCastle.X509.Extension;

namespace Visi.Signing;

/// <summary>Reads the certificate and CRL fields that the checks need.</summary>
public static class X509
{
    public static string Subject(this X509Certificate cert) => cert.SubjectDN.GetValueList(X509Name.CN).FirstOrDefault() ?? cert.SubjectDN.ToString();

    public static bool IsIssuedBy(this X509Certificate cert, X509Certificate issuer) =>
        cert.IssuerDN.Equivalent(issuer.SubjectDN) && Verified.GetOrAdd((cert, issuer), _ => Succeeds(() => cert.Verify(issuer.GetPublicKey())));

    public static bool IsIssuedBy(this X509Crl crl, X509Certificate issuer) =>
        crl.IssuerDN.Equivalent(issuer.SubjectDN) && Verified.GetOrAdd((crl, issuer), _ => Succeeds(() => crl.Verify(issuer.GetPublicKey())));

    /// <summary>Results of signature checks, for speed. Two are equal only if their whole content is, including the signature.</summary>
    private static readonly ConcurrentDictionary<(object Signed, X509Certificate Issuer), bool> Verified = [];

    /// <summary>The path from the certificate up to one of the anchors, or null.</summary>
    public static List<X509Certificate>? ChainTo(this X509Certificate cert, IEnumerable<X509Certificate> anchors, IEnumerable<X509Certificate> pool)
    {
        List<X509Certificate> chain = [cert];
        while (!anchors.Contains(chain[^1]))
        {
            if (chain.Count > 5 || anchors.Concat(pool).FirstOrDefault(c => c.GetBasicConstraints() >= 0 && chain[^1].IsIssuedBy(c)) is not { } issuer) return null;
            chain.Add(issuer);
        }
        return chain;
    }

    public static string? CrlUrl(this X509Certificate cert) => Extension(cert, X509Extensions.CrlDistributionPoints) is { } value
        ? CrlDistPoint.GetInstance(value).GetDistributionPoints().Select(p => p.DistributionPointName?.Name).OfType<GeneralNames>()
            .SelectMany(n => n.GetNames()).Select(n => n.Name.ToString()).FirstOrDefault(n => n!.StartsWith("http")) : null;

    public static IEnumerable<string> DnsNames(this X509Certificate cert) => Extension(cert, X509Extensions.SubjectAlternativeName) is { } value
        ? GeneralNames.GetInstance(value).GetNames().Where(n => n.TagNo == GeneralName.DnsName).Select(n => n.Name.ToString()!) : [];

    public static BigInteger Number(this X509Crl? crl) =>
        crl != null && Extension(crl, X509Extensions.CrlNumber) is { } value ? DerInteger.GetInstance(value).PositiveValue : BigInteger.Zero;

    /// <summary>A CRL says nothing about a certificate that had expired when it was issued, unless it has expiredCertsOnCRL (CRL-2).</summary>
    public static bool Covers(this X509Crl crl, X509Certificate cert) => crl.ThisUpdate >= cert.NotBefore && (crl.ThisUpdate <= cert.NotAfter ||
        Extension(crl, new DerObjectIdentifier(Pki.ExpiredCertsOnCrl)) is { } value && Asn1GeneralizedTime.GetInstance(value).ToDateTime() <= cert.NotAfter);

    /// <summary>The moment from which signatures no longer count: the invalidity date if there is one, otherwise the revocation date.</summary>
    public static DateTime? RevokedFrom(this X509Crl crl, X509Certificate cert)
    {
        if (crl.GetRevokedCertificate(cert.SerialNumber) is not { } entry) return null;
        var invalidity = Extension(entry, X509Extensions.InvalidityDate) is { } value ? Asn1GeneralizedTime.GetInstance(value).ToDateTime() : entry.RevocationDate;
        return invalidity < entry.RevocationDate ? invalidity : entry.RevocationDate;
    }

    private static Asn1Object? Extension(IX509Extension source, DerObjectIdentifier oid) =>
        source.GetExtensionValue(oid) is { } value ? X509ExtensionUtilities.FromExtensionValue(value) : null;

    private static bool Succeeds(Action action)
    {
        try { action(); return true; } catch (Exception) { return false; }
    }
}
