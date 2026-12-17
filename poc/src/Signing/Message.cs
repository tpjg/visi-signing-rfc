using System.Security.Cryptography;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml;
using Org.BouncyCastle.Cms;
using Org.BouncyCastle.Tsp;
using Org.BouncyCastle.X509;

namespace Visi.Signing;

public sealed class InputException(string message) : Exception(message);

/// <summary>A timestamp in the signature. Index is its position in UnsignedSignatureProperties.</summary>
public sealed record Timestamp(int Index, XmlElement Element, TimeStampToken Token)
{
    public bool IsArchive => Element.LocalName == "ArchiveTimeStamp";
    public DateTime Time => Token.TimeStampInfo.GenTime;
    public List<X509Certificate> Certificates => [.. Token.GetCertificates().EnumerateMatches(null)];
    public X509Certificate Signer => field ??= Token.GetCertificates().EnumerateMatches(Token.SignerID).First();
}

/// <summary>Something from the validation data, with the index of the property that contains it (-1: KeyInfo).</summary>
public sealed record Evidence<T>(int Index, T Value);

/// <summary>Reads a signed message. The bytes are never changed, only appended to (EX-1, LTA-6).</summary>
public sealed class Message
{
    public const string Ds = "http://www.w3.org/2000/09/xmldsig#", Xades = "http://uri.etsi.org/01903/v1.3.2#", Xades141 = "http://uri.etsi.org/01903/v1.4.1#";
    public const string ExcC14n = "http://www.w3.org/2001/10/xml-exc-c14n#", SignedData = "signedData";

    public byte[] Bytes { get; }
    public XmlDocument Document { get; }
    public XmlElement Signature { get; }
    public XmlElement Root { get; }
    public XmlElement SignedInfo => One("ds:SignedInfo");
    public XmlElement SignedProperties => One("ds:Object/xades:QualifyingProperties/xades:SignedProperties");
    public List<XmlElement> Unsigned => All("ds:Object/xades:QualifyingProperties/xades:UnsignedProperties/xades:UnsignedSignatureProperties/*");

    public Message(byte[] bytes)
    {
        Bytes = bytes;
        Document = Parse(Encoding.UTF8.GetString(bytes));
        var signatures = Document.GetElementsByTagName("Signature", Ds);
        if (signatures.Count != 1) throw new InputException($"The document has {signatures.Count} signatures instead of one.");
        Signature = (XmlElement)signatures[0]!;
        var previous = Signature.PreviousSibling;
        while (previous is XmlWhitespace or XmlSignificantWhitespace) previous = previous.PreviousSibling;
        if (previous is not XmlElement root || root.GetAttribute("id") != SignedData)
            throw new InputException("The signature does not directly follow a message root with id=\"signedData\".");
        if (Document.SelectNodes("//@*[. = 'signedData'][local-name() = 'id' or local-name() = 'Id' or local-name() = 'ID']")!.Count != 1)
            throw new InputException("More than one element has id=\"signedData\".");
        Root = root;
    }

    public X509Certificate Signer => KeyInfoCertificates.FirstOrDefault() ?? throw new InputException("KeyInfo contains no certificate.");
    private IEnumerable<X509Certificate> KeyInfoCertificates => All("ds:KeyInfo/ds:X509Data/ds:X509Certificate").Select(e => new X509Certificate(Decode(e)));

    public List<Timestamp> Timestamps => field ??= [.. Unsigned.Index().Where(p => p.Item is { LocalName: "SignatureTimeStamp", NamespaceURI: Xades } or { LocalName: "ArchiveTimeStamp", NamespaceURI: Xades141 })
        .Select(p => new Timestamp(p.Index, p.Item, new TimeStampToken(new CmsSignedData(Decode(One("xades:EncapsulatedTimeStamp", p.Item))))))];

    public List<Evidence<X509Certificate>> Certificates => field ??= [
        .. KeyInfoCertificates.Select(c => new Evidence<X509Certificate>(-1, c)),
        .. Encapsulated("EncapsulatedX509Certificate", der => new X509Certificate(der)),
        .. Timestamps.SelectMany(t => t.Certificates.Select(c => new Evidence<X509Certificate>(t.Index, c)))];

    public List<Evidence<X509Crl>> Crls => field ??= [.. Encapsulated("EncapsulatedCRLValue", der => new X509Crl(der))];

    public string Level => Unsigned.Any(p => p.LocalName == "ArchiveTimeStamp") ? "B-LTA" : All(".//xades:EncapsulatedCRLValue").Count > 0 ? "B-LT"
        : Unsigned.Any(p => p.LocalName == "SignatureTimeStamp") ? "B-T" : "B-B";

    /// <summary>The input of a timestamp: SignatureValue, or everything before an archive timestamp (EN 319 132-1, clause 5.5.2.3).</summary>
    public byte[] TimestampInput(bool archive, int index) => !archive ? C14n(One("ds:SignatureValue")) : [
        .. C14n(Root), .. C14n(SignedProperties), .. C14n(SignedInfo), .. C14n(One("ds:SignatureValue")), .. C14n(One("ds:KeyInfo")),
        .. Unsigned.Take(index).SelectMany(C14n),
        .. All("ds:Object[not(xades:QualifyingProperties)]").SelectMany(C14n)];

    /// <summary>Inserts elements at the end of UnsignedSignatureProperties, in the stored bytes.</summary>
    public Message Append(string elements)
    {
        var end = Encoding.UTF8.GetBytes($"</{Signature.SelectSingleNode(".//xades:UnsignedSignatureProperties", Ns)!.Name}>");
        var at = Bytes.AsSpan().LastIndexOf(end);
        return new Message([.. Bytes[..at], .. Encoding.UTF8.GetBytes(elements), .. Bytes[at..]]);
    }

    /// <summary>Exclusive canonicalization of one element. It does not depend on what surrounds the element (SIG-5).</summary>
    public static byte[] C14n(XmlElement element)
    {
        var transform = new XmlDsigExcC14NTransform();
        transform.LoadInput(element.SelectNodes("descendant-or-self::node() | descendant-or-self::*/@* | descendant-or-self::*/namespace::*")!);
        return ((MemoryStream)transform.GetOutput(typeof(Stream))).ToArray();
    }

    public static XmlDocument Parse(string xml)
    {
        using var reader = XmlReader.Create(new StringReader(xml), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        var document = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        document.Load(reader);
        return document;
    }

    /// <summary>Prepares pasted XML for signing. Only the declaration, the byte order mark, outer whitespace and the id change.</summary>
    public static string Prepare(string xml)
    {
        xml = xml.TrimStart('\uFEFF').Trim();
        XmlDocument document;
        try { document = Parse(xml); }
        catch (XmlException e) { throw new InputException($"This is not well-formed XML, or it has a document type definition: {e.Message}"); }
        if (document.ChildNodes.Cast<XmlNode>().Any(n => n is XmlComment or XmlProcessingInstruction))
            throw new InputException("Comments and processing instructions outside the root element are not signed. Remove them.");
        xml = Regex.Replace(xml, @"^<\?xml\s.*?\?>\s*", "", RegexOptions.Singleline);
        var id = document.DocumentElement!.GetAttributeNode("id")?.Value;
        if (id is not (null or SignedData)) throw new InputException($"The root element has id=\"{id}\". A signed message needs id=\"{SignedData}\".");
        return id == null ? Regex.Replace(xml, @"^<[^\s/>]+", $"$0 id=\"{SignedData}\"") : xml;
    }

    private static byte[] Decode(XmlElement element) => Convert.FromBase64String(element.InnerText);
    private IEnumerable<Evidence<T>> Encapsulated<T>(string name, Func<byte[], T> read) =>
        Unsigned.SelectMany((p, i) => All($".//xades:{name}", p).Select(e => new Evidence<T>(i, read(Decode(e)))));
    public List<XmlElement> All(string path, XmlElement? from = null) => [.. (from ?? Signature).SelectNodes(path, Ns)!.Cast<XmlElement>()];
    public XmlElement One(string path, XmlElement? from = null) => All(path, from) is [var one] ? one : throw new InputException($"The signature needs exactly one {path}.");

    private XmlNamespaceManager Ns => field ??= CreateNamespaces();
    private XmlNamespaceManager CreateNamespaces()
    {
        var ns = new XmlNamespaceManager(Document.NameTable);
        ns.AddNamespace("ds", Ds);
        ns.AddNamespace("xades", Xades);
        return ns;
    }
}
