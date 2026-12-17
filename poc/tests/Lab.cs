using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Text.Json.Nodes;
using Org.BouncyCastle.X509;
using Visi.Signing;

namespace Visi.Tests;

/// <summary>A copy of one test PKI that starts on 1 March 2027, with its own clock.</summary>
public sealed class Lab
{
    public const string Xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <visiXML_MessageSchema xmlns="http://www.visi.example/schemas/bridge">
          <RequestApproval id="m_1">
            <remark>Beoordeling wapening dek 3 — ≥ 12 mm, graag vóór vrijdag &amp; ondertekend</remark>
            <amount currency='€'>1 250,00</amount><empty/>
          </RequestApproval>
        </visiXML_MessageSchema>
        """;
    public static readonly DateTime Start = new(2027, 3, 1, 9, 0, 0, DateTimeKind.Utc);
    public static readonly DateTime SignedAt = Start.AddDays(40);
    private static readonly string Data = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(Here())!, "../data"));
    private static readonly Lazy<string> Template = new(() =>
    {
        var dir = Path.Combine(Data, "test-pki");
        var clock = new SimClock();
        clock.MoveTo(Start);
        Pki.Create(dir, clock, Start);
        return dir;
    });

    public SimClock Clock { get; } = new();
    public Pki Pki { get; }
    public TrustStore Trust { get; }
    private readonly string _dir = Path.Combine(Data, "test", Guid.NewGuid().ToString("N")[..8]);

    public Lab((double, double)[]? timestampPeriods = null)
    {
        Clock.MoveTo(Start);
        if (timestampPeriods != null) Pki = Pki.Create(_dir, Clock, Start, timestampPeriods);
        else
        {
            foreach (var file in Directory.GetFiles(Template.Value, "*", SearchOption.AllDirectories))
            {
                var copy = Path.Combine(_dir, Path.GetRelativePath(Template.Value, file));
                Directory.CreateDirectory(Path.GetDirectoryName(copy)!);
                File.Copy(file, copy);
            }
            Pki = new Pki(_dir, Clock);
        }
        Trust = new TrustStore(Pki.Trust);
        MoveTo(SignedAt);
    }

    public TimestampService Tsa => TimestampService.LocalTest(Pki, Clock);

    /// <summary>Moves the clock. Every CA publishes its CRL on schedule.</summary>
    public void MoveTo(DateTime time)
    {
        Clock.MoveTo(time);
        Pki.PublishDue();
    }

    public async Task<Message> Sign(string level = "B-LT", string xml = Xml, string server = "vendor-a/server")
    {
        var message = Signer.Sign(xml, Pki.Load(server), Pki.Certificate(server.Split('/')[0] + "/issuing-1"), Clock.Now);
        message = await Signer.AddTimestamp(message, [Tsa]);
        return level == "B-T" ? message : Signer.AddValidationData(message, Trust, Clock.Now);
    }

    public async Task<Message> Archive(Message message, DateTime at, bool check = true)
    {
        MoveTo(at);
        return await Visi.Signing.Archive.Run(message.Bytes, Trust, [Tsa], Clock.Now, check);
    }

    public Report Validate(Message message, bool receiving = false, string? host = null) => Validate(message.Bytes, receiving, host);
    public Report Validate(byte[] message, bool receiving = false, string? host = null) => Validator.Validate(message, Trust, Clock.Now, receiving, host);

    /// <summary>Validates with DSS, without network. The input and the output are kept in data/cases.</summary>
    /// <param name="mode">default, strict or algorithms; see DssCheck.java.</param>
    public JsonNode Dss(string name, Message message, DateTime date, X509Crl[] extra, string mode = "default")
    {
        var folder = Path.Combine(Data, "cases", name);
        if (Directory.Exists(folder)) Directory.Delete(folder, true);
        void Write(string file, byte[] content)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(Path.Combine(folder, file))!);
            File.WriteAllBytes(Path.Combine(folder, file), content);
        }
        Write("message.xml", message.Bytes);
        foreach (var (i, root) in Trust.Roots.Select(r => r.Certificate.GetEncoded()).Concat(Trust.TimestampIssuers.Select(t => t.Certificate)).Index()) Write($"trusted/{i}.cer", root);
        foreach (var (i, crl) in extra.Index()) Write($"extra/{i}.crl", crl.GetEncoded());

        _ = Image.Value;
        var output = Docker("run", "--rm", "--network", "none", "-v", $"{folder}:/case:ro", "--entrypoint", "java", "dss-check",
            "-cp", mode == "strict" ? "/app/patch:/app/lib/*" : "/app/lib/*", "DssCheck", "/case", date.ToString("yyyy-MM-ddTHH:mm:ssZ"), mode);
        File.WriteAllText(Path.Combine(folder, "dss.json"), output);
        return JsonNode.Parse(output)!;
    }

    private static readonly Lazy<string> Image = new(() => Docker("build", "-q", "-t", "dss-check", Path.Combine(Data, "../dss-check")));

    private static string Docker(params string[] arguments)
    {
        using var process = Process.Start(new ProcessStartInfo("docker", arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var errors = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, errors.Result);
        return output;
    }

    private static string Here([CallerFilePath] string path = "") => path;
}
