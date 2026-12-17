using Visi.Signing;

namespace Visi.Web;

/// <summary>Connects the pages to the signing library. All state is in files in data/app.</summary>
public sealed class Poc
{
    public string Dir { get; }
    public SimClock Clock { get; private set; }
    public Pki Pki { get; private set; }
    /// <summary>A new one for each operation, so that the CRLs of real services are fetched once per operation.</summary>
    public TrustStore Trust => new(Pki.Trust);
    private string ArchiveDir => Path.Combine(Dir, "archive");

    public Poc(IWebHostEnvironment environment)
    {
        Dir = Path.GetFullPath(Path.Combine(environment.ContentRootPath, "../../data/app"));
        Clock = new SimClock(Path.Combine(Dir, "clock-offset.txt"));
        Pki = new Pki(Dir, Clock);
    }

    /// <summary>Deletes everything and returns to the real time.</summary>
    public void StartOver(DateTime? start = null)
    {
        if (Directory.Exists(Dir)) Directory.Delete(Dir, true);
        Directory.CreateDirectory(ArchiveDir);
        Clock = new SimClock(Path.Combine(Dir, "clock-offset.txt"));
        Pki = Pki.Create(Dir, Clock, start ?? Clock.Now.AddDays(-1));
    }

    /// <summary>While the clock is shifted, a real service would return a time that does not match.</summary>
    public IEnumerable<TimestampService> Services => Clock.IsShifted ? [TestService] : [TestService, .. TimestampService.AllReal];
    private TimestampService TestService => TimestampService.LocalTest(Pki, Clock);

    /// <summary>Signs, validates with the code for incoming messages, and stores the message if it is correct.</summary>
    public async Task<(Message Message, Report Report, string? File)> Sign(string xml, string vendor, string level, string service)
    {
        var (trust, all) = (Trust, Services.ToList());
        var chosen = all.Find(s => s.Name == service) ?? all[0];
        var message = Signer.Sign(xml, Pki.Load($"{vendor}/server"), Pki.Certificate($"{vendor}/issuing-1"), Clock.Now);
        message = await Signer.AddTimestamp(message, [chosen, .. all.Where(s => s != chosen && !s.TestOnly && !chosen.TestOnly)]);
        if (level == "B-LT") message = Signer.AddValidationData(message, trust, Clock.Now);

        var report = Validator.Validate(message.Bytes, trust, Clock.Now, receiving: true, Pki.Host(vendor));
        if (report.FirstFailure != null) return (message, report, null);
        var file = $"message-{Directory.GetFiles(ArchiveDir, "*.xml").Length + 1:00}-{vendor}.xml";
        File.WriteAllBytes(Path.Combine(ArchiveDir, file), message.Bytes);
        return (message, report, file);
    }

    public Report Receive(byte[] message, string host)
    {
        var trust = Trust;
        var report = Validator.Validate(message, trust, Clock.Now, receiving: true, host);
        if (report.FirstFailure == null) trust.Remember(host, report.Vendor!);
        return report;
    }

    public byte[] Read(string file) => File.ReadAllBytes(Path.Combine(ArchiveDir, Path.GetFileName(file)));

    public List<(string File, Report Report, Schedule? Schedule)> Archive => [.. Directory.GetFiles(ArchiveDir, "*.xml").Order().Select(path =>
    {
        var trust = Trust;
        var report = Validator.Validate(File.ReadAllBytes(path), trust, Clock.Now);
        return (Path.GetFileName(path), report, report.Status is Status.Valid or Status.ValidAtTheTimeOfSigning ? Signing.Archive.Next(report.Message!, trust) : null);
    })];

    /// <summary>The original stays in place until the new version has been validated.</summary>
    public async Task<string> Run(string file)
    {
        try
        {
            var message = await Signing.Archive.Run(Read(file), Trust, [TestService], Clock.Now);
            var path = Path.Combine(ArchiveDir, Path.GetFileName(file));
            File.WriteAllBytes(path + ".new", message.Bytes);
            File.Move(path + ".new", path, overwrite: true);
            return $"{file}: {message.Level}, {message.Timestamps.Count(t => t.IsArchive)} archive timestamps. The existing bytes are unchanged.";
        }
        catch (Exception e) when (e is InputException or TimestampsUnavailableException or InvalidOperationException) { return $"{file}: {e.Message}"; }
    }

    /// <summary>Moves the clock forward. Meanwhile, every CA publishes its CRL on schedule.</summary>
    public void MoveForward(int days)
    {
        Clock.MoveTo(Clock.Now.AddDays(Math.Max(days, 0)));
        Pki.PublishDue();
    }
}
