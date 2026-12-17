using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.X509;
using Visi.Signing;
using Xunit.Abstractions;

namespace Visi.Tests;

/// <summary>Cases H1 to H9 of the handoff. DSS is the reference (D9). RESULTS.md explains the outcomes.</summary>
public class Hypotheses(ITestOutputHelper output)
{
    private static DateTime Years(double years) => Lab.Start.AddDays(years * 365);
    private const string Issuing = "vendor-a/issuing-1", Root = "vendor-a/root-1", Tsa = "test-tsa/issuing-1";
    /// <summary>Runs on time: each one before the timestamp certificate of the previous one expires (figure 3).</summary>
    private static readonly DateTime[] OnTime = [Lab.SignedAt.AddDays(20), Years(1.3), Years(8.5), Years(16.5)];

    /// <summary>
    /// Validates with the default DSS, from the message alone, and with the strict one. The strict one needs a current CRL for the
    /// timestamps. A validator with a network would fetch it; here it is supplied, or appended if there are archive timestamps.
    /// </summary>
    private void Check(string name, Lab lab, Message message, DateTime date, string expected, string expectedStrict, params X509Crl[] extra)
    {
        lab.MoveTo(date.AddDays(-1));
        var own = lab.Validate(message);
        output.WriteLine($"{name}: {message.Level}, {message.Timestamps.Count} timestamps, {message.Bytes.Length} bytes. Own validator: {own.Status}. {own.Explanation}");
        var current = message.Level == "B-LTA" ? Signer.AddValidationData(message, lab.Trust, lab.Clock.Now) : message;
        var results = new[] { lab.Dss(name, message, date, extra), lab.Dss($"{name}-strict", current, date, extra.Length > 0 ? extra : [Crl(lab, Tsa)], "strict") };
        foreach (var result in results) output.WriteLine(result.ToJsonString());
        Assert.Equal([expected, expectedStrict], results.Select(r => $"{r["indication"]} {r["subIndication"]}".Trim()));
    }

    private static X509Crl Crl(Lab lab, string ca) => lab.Trust.FetchCrl($"{Pki.Url}{ca}.crl")!;

    [Theory]
    [InlineData("H1", true, "TOTAL_PASSED")]
    [InlineData("H1-without-expiredCertsOnCRL", false, "INDETERMINATE CERTIFICATE_CHAIN_GENERAL_FAILURE")]
    public async Task H1_Server_certificate_expired(string name, bool expiredCerts, string expected)
    {
        var lab = new Lab();
        lab.Pki.StatesExpiredCerts = ca => ca != Issuing || expiredCerts;
        var message = await lab.Sign("B-T");
        lab.MoveTo(Lab.Start.AddMonths(14));
        var crl = lab.Pki.PublishCrl(Issuing);
        Check(name, lab, message, lab.Clock.Now.AddDays(1), expected, expected, crl, Crl(lab, Root), Crl(lab, Tsa));
    }

    [Fact]
    public async Task H1_Server_certificate_expired_at_level_B_LT()
    {
        var lab = new Lab();
        Check("H1-B-LT", lab, await lab.Sign(), Lab.Start.AddMonths(14), "TOTAL_PASSED", "TOTAL_PASSED");
    }

    [Fact]
    public async Task H2_Issuing_CA_expired()
    {
        var lab = new Lab([(0, 15)]);
        Check("H2", lab, await lab.Sign(), Lab.Start.AddYears(10).AddDays(10), "INDETERMINATE OUT_OF_BOUNDS_NO_POE", "TOTAL_PASSED");
    }

    [Fact]
    public async Task H3_Timestamp_certificate_expired()
    {
        var lab = new Lab();
        Check("H3", lab, await lab.Sign(), Years(1.6), "INDETERMINATE OUT_OF_BOUNDS_NOT_REVOKED", "INDETERMINATE TRY_LATER");
    }

    [Fact]
    public async Task H4_Only_CRLs_older_than_the_signature()
    {
        var lab = new Lab();
        var message = await lab.Sign();
        Freeze(lab, Issuing, Root);
        foreach (var run in OnTime) message = await lab.Archive(message, run, check: false);
        Check("H4", lab, message, Years(20.5), "TOTAL_PASSED", "INDETERMINATE TRY_LATER");
    }

    [Fact]
    public async Task H5_No_root_CRL_after_the_first_run()
    {
        var lab = new Lab();
        var message = await lab.Archive(await lab.Sign(), OnTime[0]);
        Freeze(lab, Root);
        foreach (var run in OnTime[1..3]) message = await lab.Archive(message, run, check: false);
        Check("H5", lab, message, Years(11), "TOTAL_PASSED", "INDETERMINATE TRY_LATER");
    }

    /// <summary>The variants have a timestamp service whose CRLs lack expiredCertsOnCRL, without and with the next CRL added after each run.
    /// Clause 5.6.3.4 step 5(c) does not look back for a timestamp without a fresh CRL, as it does for the signature. So neither variant passes in strict mode.</summary>
    [Theory]
    [InlineData("H6", true, false, "TOTAL_PASSED")]
    [InlineData("H6-timestamp-CRL-without-expiredCertsOnCRL", false, false, "INDETERMINATE REVOCATION_OUT_OF_BOUNDS_NO_POE")]
    [InlineData("H6-timestamp-CRL-added-after-each-run", false, true, "INDETERMINATE REVOCATION_OUT_OF_BOUNDS_NO_POE")]
    public async Task H6_All_runs_on_time(string name, bool expiredCerts, bool addNextCrl, string expectedStrict)
    {
        var lab = new Lab();
        lab.Pki.StatesExpiredCerts = ca => ca != Tsa || expiredCerts;
        lab.Pki.PublishCrl(Tsa);
        var message = await lab.Sign();
        foreach (var run in OnTime)
        {
            message = await lab.Archive(message, run, check: expiredCerts || addNextCrl);
            if (!addNextCrl) continue;
            lab.MoveTo(run.AddDays(8));
            message = Signer.AddValidationData(message, lab.Trust, lab.Clock.Now);
        }
        var date = new DateTime(2045, 6, 1, 0, 0, 0, DateTimeKind.Utc);
        Check(name, lab, message, date, "TOTAL_PASSED", expectedStrict);
        if (name != "H6") return;
        var algorithms = lab.Dss("H6-algorithms", message, date, [], "algorithms"); // LTA-5: the policy trusts RSA until 2035, and all timestamps use RSA
        Assert.Equal("CRYPTO_CONSTRAINTS_FAILURE_NO_POE", (string?)algorithms["subIndication"]);
    }

    [Theory]
    [InlineData("H7", 1, null, "TOTAL_PASSED")]
    [InlineData("H8", -1, null, "INDETERMINATE REVOKED_NO_POE")]
    [InlineData("H8-invalidity-date-before-the-timestamp", 1, -1, "TOTAL_PASSED")]
    public async Task H7_H8_Server_certificate_revoked(string name, int revokedAfterDays, int? invalidAfterDays, string expected)
    {
        var lab = new Lab();
        async Task<X509Crl> Revoke()
        {
            lab.MoveTo(Lab.SignedAt.AddDays(revokedAfterDays));
            return await Task.FromResult(lab.Pki.PublishCrl(Issuing, lab.Pki.Certificate("vendor-a/server"), CrlReason.KeyCompromise,
                invalidAfterDays is { } days ? Lab.SignedAt.AddDays(days) : null));
        }
        var crl = revokedAfterDays < 0 ? await Revoke() : null;
        lab.MoveTo(Lab.SignedAt);
        var message = await lab.Sign();
        crl ??= await Revoke();
        Check(name, lab, message, Lab.SignedAt.AddDays(2), expected, expected, crl, Crl(lab, Root), Crl(lab, Tsa));
    }

    [Fact]
    public async Task H9_Document_signing_as_only_extended_key_usage()
    {
        var lab = new Lab();
        Check("H9", lab, await lab.Sign(), Lab.SignedAt.AddHours(1), "TOTAL_PASSED", "TOTAL_PASSED");
    }

    /// <summary>From now on, these CAs no longer publish anything new.</summary>
    private static void Freeze(Lab lab, params string[] cas)
    {
        var old = cas.ToDictionary(ca => $"{Pki.Url}{ca}.crl", ca => Crl(lab, ca).GetEncoded());
        var live = new TrustStore(lab.Pki.Trust);
        lab.Trust.CrlSource = url => old.TryGetValue(url, out var crl) ? crl : live.FetchCrl(url)?.GetEncoded();
    }
}
