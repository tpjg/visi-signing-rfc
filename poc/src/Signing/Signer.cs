using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;

namespace Visi.Signing;

/// <summary>Creates signatures and raises them to a higher level. Appendix A and B of the proposal show the result.</summary>
public static class Signer
{
    /// <summary>Level B-B: the message signature over the message root and the signed properties (SIG-2 to SIG-4).</summary>
    public static Message Sign(string xml, Identity server, X509Certificate issuingCa, DateTime now)
    {
        var root = Message.Prepare(xml);

        string Build(string messageDigest = "", string propertiesDigest = "", string signatureValue = "") =>
            $"""
            <signedMessage>{root}<ds:Signature xmlns:ds="{Message.Ds}" Id="sig"><ds:SignedInfo>
            <ds:CanonicalizationMethod Algorithm="{Message.ExcC14n}"/>
            <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
            <ds:Reference Id="ref-message" URI="#signedData"><ds:Transforms><ds:Transform Algorithm="{Message.ExcC14n}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{messageDigest}</ds:DigestValue></ds:Reference>
            <ds:Reference URI="#signedProperties" Type="http://uri.etsi.org/01903#SignedProperties"><ds:Transforms><ds:Transform Algorithm="{Message.ExcC14n}"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{propertiesDigest}</ds:DigestValue></ds:Reference>
            </ds:SignedInfo>
            <ds:SignatureValue>{signatureValue}</ds:SignatureValue>
            <ds:KeyInfo><ds:X509Data>{Encapsulate("ds:X509Certificate", [server.Cert.GetEncoded(), issuingCa.GetEncoded()])}</ds:X509Data></ds:KeyInfo>
            <ds:Object><xades:QualifyingProperties xmlns:xades="{Message.Xades}" Target="#sig"><xades:SignedProperties Id="signedProperties">
            <xades:SignedSignatureProperties><xades:SigningTime>{now:yyyy-MM-ddTHH:mm:ssZ}</xades:SigningTime><xades:SigningCertificateV2><xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue>{Digest(server.Cert.GetEncoded())}</ds:DigestValue></xades:CertDigest></xades:Cert></xades:SigningCertificateV2></xades:SignedSignatureProperties>
            <xades:SignedDataObjectProperties><xades:DataObjectFormat ObjectReference="#ref-message"><xades:MimeType>text/xml</xades:MimeType></xades:DataObjectFormat></xades:SignedDataObjectProperties>
            </xades:SignedProperties><xades:UnsignedProperties><xades:UnsignedSignatureProperties></xades:UnsignedSignatureProperties></xades:UnsignedProperties></xades:QualifyingProperties></ds:Object></ds:Signature></signedMessage>
            """.ReplaceLineEndings("\n");

        Message Read(string text) => new(Encoding.UTF8.GetBytes(text));
        var draft = Read(Build());
        var (message, properties) = (Digest(Message.C14n(draft.Root)), Digest(Message.C14n(draft.SignedProperties)));
        var signer = SignerUtilities.InitSigner("SHA256withRSA", true, server.Key, new SecureRandom());
        signer.BlockUpdate(Message.C14n(Read(Build(message, properties)).SignedInfo));
        return Read(Build(message, properties, Convert.ToBase64String(signer.GenerateSignature())));
    }

    /// <summary>Level B-T: a timestamp over the message signature. With archive: a timestamp over everything (B-LTA).</summary>
    public static async Task<Message> AddTimestamp(Message message, IEnumerable<TimestampService> services, bool archive = false)
    {
        var token = await TimestampService.Request(message.TimestampInput(archive, message.Unsigned.Count), services);
        var name = archive ? "xades141:ArchiveTimeStamp" : "xades:SignatureTimeStamp";
        return message.Append($"""<{name} {Namespaces}><ds:CanonicalizationMethod Algorithm="{Message.ExcC14n}"/>{Encapsulate("xades:EncapsulatedTimeStamp", [token.GetEncoded()])}</{name}>""");
    }

    /// <summary>
    /// Level B-LT: adds the certificates and current CRLs that the message does not contain yet (SIG-7, LTA-1).
    /// The validation data of the newest timestamp directly follows that timestamp. The rest goes into CertificateValues
    /// and RevocationValues the first time, and into AnyValidationData in later runs.
    /// </summary>
    public static Message AddValidationData(Message message, TrustStore trust, DateTime now)
    {
        var known = message.Certificates.Select(c => c.Value).ToHashSet();
        var crls = message.Crls.Select(c => c.Value).ToHashSet();

        string Missing(IEnumerable<X509Certificate> signers)
        {
            var chain = signers.Select(s => trust.Chain(s, message) ?? throw new InvalidOperationException($"No trusted issuer for {s.Subject()}.")).SelectMany(c => c).Distinct().ToList();
            var newCertificates = chain.Where(known.Add).Select(c => c.GetEncoded()).ToList();
            var newCrls = chain.Where(c => c.CrlUrl() != null && chain.Any(i => c.IsIssuedBy(i) && i.NotAfter > now))
                .Select(c => trust.FetchCrl(c.CrlUrl()!)).OfType<X509Crl>().Distinct().Where(crls.Add).Select(c => c.GetEncoded()).ToList();
            return (newCertificates.Count == 0 ? "" : $"<xades:CertificateValues {Namespaces}>{Encapsulate("xades:EncapsulatedX509Certificate", newCertificates)}</xades:CertificateValues>")
                 + (newCrls.Count == 0 ? "" : $"<xades:RevocationValues {Namespaces}><xades:CRLValues>{Encapsulate("xades:EncapsulatedCRLValue", newCrls)}</xades:CRLValues></xades:RevocationValues>");
        }
        string Wrap(string name, string content) => content == "" ? "" : $"<xades141:{name} {Namespaces}>{content}</xades141:{name}>";

        var timestamps = message.Timestamps;
        var directlyAfter = timestamps[^1].Index == message.Unsigned.Count - 1;
        var forNewest = directlyAfter ? Wrap("TimeStampValidationData", Missing([timestamps[^1].Signer])) : "";
        var rest = Missing([message.Signer, .. timestamps.Select(t => t.Signer)]);
        return message.Append(forNewest + (message.Level == "B-T" ? rest : Wrap("AnyValidationData", rest)));
    }

    private static readonly string Namespaces = $"xmlns:ds=\"{Message.Ds}\" xmlns:xades=\"{Message.Xades}\" xmlns:xades141=\"{Message.Xades141}\"";
    private static string Encapsulate(string element, IEnumerable<byte[]> values) => string.Concat(values.Select(v => $"<{element}>{Convert.ToBase64String(v)}</{element}>"));
    private static string Digest(byte[] data) => Convert.ToBase64String(SHA256.HashData(data));
}
