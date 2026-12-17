using System.Text;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Visi.Signing;

namespace Visi.Tests;

/// <summary>ST-02 to ST-12 and ST-14 from section 14 of the proposal, and the input rules. ST-01 and ST-13 need two real systems.</summary>
public class Scenarios
{
    private const string Server = "vendor-a/server", Issuing = "vendor-a/issuing-1";
    private static readonly string Host = Pki.Host("vendor-a");
    private static readonly DateTime[] Runs = [Lab.SignedAt.AddDays(20), Lab.SignedAt.AddMonths(14), Lab.Start.AddYears(8).AddMonths(6), Lab.Start.AddYears(16).AddMonths(6)];
    private static readonly TimestampService Down = new("down", true, _ => throw new HttpRequestException("no answer"));

    private static void AssertCode(string? code, Report report) => Assert.Equal(code, report.FirstFailure?.Code);
    private static byte[] Utf8(string text) => Encoding.UTF8.GetBytes(text);
    private static string Text(Message message) => Encoding.UTF8.GetString(message.Bytes);

    /// <summary>Replaces one character at 40 places in each part.</summary>
    [Theory]
    [InlineData("<visiXML_MessageSchema", "</visiXML_MessageSchema>", "SIG-E01 SIG-E02")] // ST-02. A change in a tag makes the XML unreadable: SIG-E01.
    [InlineData("<xades:SignedProperties", "</xades:SignedProperties>", "SIG-E01 SIG-E02")]
    [InlineData("<ds:SignatureValue>", "</ds:SignatureValue>", "SIG-E01 SIG-E02")]
    [InlineData("<xades:EncapsulatedCRLValue>", "</xades:EncapsulatedCRLValue>", null)]
    [InlineData("<xades:EncapsulatedX509Certificate>", "</xades:EncapsulatedX509Certificate>", null)]
    [InlineData("<xades141:ArchiveTimeStamp", "</xades141:ArchiveTimeStamp>", null)]
    public async Task ST02_One_changed_character(string from, string to, string? codes)
    {
        var lab = new Lab();
        var text = Text(await lab.Archive(await lab.Sign(), Runs[0]));
        Assert.Equal(Status.Valid, lab.Validate(Utf8(text)).Status);
        var (start, end) = (text.IndexOf(from), text.IndexOf(to));
        for (var i = 0; i < 40; i++)
        {
            var at = start + 1 + (end - start - 1) * i / 40;
            if (char.IsWhiteSpace(text[at])) at++;
            var report = lab.Validate(Utf8($"{text[..at]}{(text[at] == 'A' ? 'B' : 'A')}{text[(at + 1)..]}"));
            Assert.True(report.Status is Status.Invalid or Status.Undetermined, $"Accepted with another character at {at}: {text[(at - 10)..(at + 20)]}");
            if (codes != null) Assert.Contains(report.FirstFailure!.Code, codes);
        }
    }

    [Fact]
    public async Task ST03_Signature_inside_the_message()
    {
        var lab = new Lab();
        var text = Text(await lab.Sign());
        var signature = text[text.IndexOf("<ds:Signature ")..text.IndexOf("</signedMessage>")];
        AssertCode("SIG-E01", lab.Validate(Utf8(text.Replace(signature, "").Replace("</visiXML_MessageSchema>", signature + "</visiXML_MessageSchema>"))));
    }

    [Fact]
    public async Task ST04_Expired_server_certificate()
    {
        var lab = new Lab();
        lab.MoveTo(lab.Pki.Certificate(Server).NotAfter.AddHours(1));
        AssertCode("SIG-E05", lab.Validate(await lab.Sign(), true, Host));
    }

    [Theory]
    [InlineData(-1, "SIG-E06")] // ST-05
    [InlineData(1, null)] // ST-06
    public async Task ST05_ST06_Revoked_certificate(int hours, string? code)
    {
        var lab = new Lab();
        var message = await lab.Sign();
        lab.MoveTo(Lab.SignedAt.AddHours(2));
        lab.Pki.PublishCrl(Issuing, lab.Pki.Certificate(Server), CrlReason.KeyCompromise, Lab.SignedAt.AddHours(hours));
        AssertCode(code, lab.Validate(message, true, Host));
        AssertCode("SIG-E06", lab.Validate(await lab.Sign(), true, Host));
    }

    [Fact]
    public async Task ST07_Unlisted_CA()
    {
        var (lab, other) = (new Lab(), new Lab([(0, 1.5)])); // the other lab has its own keys
        AssertCode("SIG-E03", lab.Validate(await other.Sign(), true, Host)); // nor is its timestamp service accepted
        var message = Signer.Sign(Lab.Xml, other.Pki.Load(Server), other.Pki.Certificate(Issuing), lab.Clock.Now);
        AssertCode("SIG-E04", lab.Validate(await Signer.AddTimestamp(message, [lab.Tsa]), true, Host));
    }

    [Fact]
    public async Task ST08_Certificate_of_another_vendor_for_a_known_host()
    {
        var lab = new Lab();
        AssertCode("SIG-E07", lab.Validate(await lab.Sign(server: "vendor-b/server"), true, Host));

        // EX-4: vendor B issues a certificate for the host of vendor A. This is noticed only after the first message.
        lab.Pki.IssueServer("vendor-b", Host, Lab.Start, Lab.Start.AddMonths(13), "false");
        var forged = await lab.Sign(server: "vendor-b/false");
        AssertCode(null, lab.Validate(forged, true, Host));
        lab.Trust.Remember(Host, "vendor-a");
        AssertCode("SIG-E07", lab.Validate(forged, true, Host));
    }

    [Fact]
    public async Task ST09_ST10_Timestamp_services_unavailable()
    {
        var lab = new Lab();
        var message = Signer.Sign(Lab.Xml, lab.Pki.Load(Server), lab.Pki.Certificate(Issuing), lab.Clock.Now);
        await Assert.ThrowsAsync<TimestampsUnavailableException>(() => Signer.AddTimestamp(message, [Down, Down]));
        AssertCode("SIG-E03", lab.Validate(message, true, Host)); // without a timestamp it is not acceptable
        AssertCode(null, lab.Validate(Signer.AddValidationData(await Signer.AddTimestamp(message, [Down, lab.Tsa]), lab.Trust, lab.Clock.Now), true, Host));
    }

    [Theory]
    [InlineData("B-T")]
    [InlineData("B-LT")]
    public async Task ST11_ST12_Archive_runs(string level)
    {
        var lab = new Lab();
        var original = await lab.Sign(level);
        Assert.Equal(level, original.Level);
        var message = original;
        foreach (var run in Runs)
        {
            var previous = message;
            message = await lab.Archive(previous, run);
            Assert.True(Archive.OnlyAppended(previous.Bytes, message.Bytes));
        }
        Assert.True(Archive.OnlyAppended(original.Bytes, message.Bytes));
        Assert.Equal(1 + Runs.Length, message.Timestamps.Count);

        lab.MoveTo(Lab.Start.AddYears(20).AddMonths(6)); // only the certificate of the newest timestamp is still valid
        Assert.Equal(Status.ValidAtTheTimeOfSigning, lab.Validate(message).Status);
        Assert.Equal(Status.Undetermined, lab.Validate(original).Status);
        var dss = lab.Dss($"ST-11-{level}", message, lab.Clock.Now, []);
        Assert.Equal(("XAdES-BASELINE-LTA", "TOTAL_PASSED"), ((string?)dss["format"], (string?)dss["indication"]));
        Assert.NotEqual("TOTAL_PASSED", (string?)lab.Dss($"ST-12-{level}-without-runs", original, lab.Clock.Now, [])["indication"]);
    }

    [Fact]
    public async Task Archive_run_refuses_a_wrong_message_and_a_run_that_is_too_early()
    {
        var lab = new Lab();
        var message = await lab.Sign();
        await Assert.ThrowsAsync<InputException>(() => lab.Archive(message, Lab.SignedAt.AddMinutes(1))); // LTA-2: no newer CRL yet
        var changed = new Message(Utf8(Text(message).Replace("vrijdag", "maandag")));
        await Assert.ThrowsAsync<InputException>(() => lab.Archive(changed, Runs[0]));
    }

    [Fact]
    public void ST14_Check_of_the_trust_repository()
    {
        var lab = new Lab();
        const string path = $"status/{Issuing}.crl";
        var old = lab.Trust.FetchCrl($"{Pki.Url}{Issuing}.crl")!.GetEncoded();
        var current = lab.Pki.PublishCrl(Issuing).GetEncoded();
        string? Refuse(string file, byte[] content) => TrustCheck.Refuse(lab.Pki.Trust, file, content, lab.Clock.Now);

        Assert.Contains("number", Refuse(path, old));
        Assert.Contains("number", Refuse(path, current));
        Assert.Contains("Not signed", Refuse(path, lab.Pki.PublishCrl("vendor-b/issuing-1").GetEncoded()));
        Assert.Contains("status branch", Refuse("main/vendors/vendor-a/root-1.cer", lab.Pki.Certificate("vendor-a/root-1").GetEncoded()));
        Assert.Contains("status branch", Refuse("status/vendor-a/../vendor-b/issuing-1.crl", current));
        Assert.Contains("Unreadable", Refuse(path, [1, 2, 3]));
        Assert.Null(Refuse("status/vendor-a/issuing-1.cer", lab.Pki.Certificate(Issuing).GetEncoded()));
        Assert.NotNull(Refuse("status/vendor-a/issuing-2.cer", lab.Pki.Certificate(Server).GetEncoded()));

        var newer = lab.Pki.PublishCrl(Issuing).GetEncoded();
        File.WriteAllBytes(Path.Combine(lab.Pki.Trust, path), current); // as if the newer one has not been merged yet
        Assert.Null(Refuse(path, newer));
        lab.Clock.MoveTo(lab.Clock.Now.AddDays(15));
        Assert.Contains("expired", Refuse(path, newer));
    }

    [Fact]
    public async Task Message_survives_another_wrapper()
    {
        var lab = new Lab();
        var text = Text(await lab.Archive(await lab.Sign(), Runs[0]));
        var moved = text.Replace("<signedMessage>", """<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:xades="urn:other"><s:Body><parseMessage xmlns="http://www.visi.nl/schemas/20140331">""")
            .Replace("</signedMessage>", "</parseMessage></s:Body></s:Envelope>");
        Assert.Equal(Status.Valid, lab.Validate(Utf8(moved)).Status);
    }

    [Fact]
    public async Task Only_the_declaration_the_byte_order_mark_and_the_id_change()
    {
        var lab = new Lab();
        var signed = Text(await lab.Sign(xml: "\uFEFF" + Lab.Xml + "\n"));
        var body = Lab.Xml[Lab.Xml.IndexOf("<visi")..];
        Assert.StartsWith("<signedMessage>" + body.Replace("<visiXML_MessageSchema", "<visiXML_MessageSchema id=\"signedData\"") + "<ds:Signature", signed);
    }

    [Theory]
    [InlineData("<a><b></a>")]
    [InlineData("<!DOCTYPE a [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><a>&e;</a>")]
    [InlineData("<a id='other'/>")]
    [InlineData("<!-- note --><a/>")]
    [InlineData("")]
    [InlineData("<a><b id='signedData'/></a>")]
    public async Task Unusable_input_is_refused(string xml) => await Assert.ThrowsAsync<InputException>(() => new Lab().Sign(xml: xml));
}
