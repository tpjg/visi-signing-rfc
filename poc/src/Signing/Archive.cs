using Org.BouncyCastle.X509;

namespace Visi.Signing;

/// <summary>When the next archive run is needed (LTA-2 to LTA-4).</summary>
public sealed record Schedule(string FirstToExpire, DateTime Expires, DateTime RunFrom, DateTime RunBefore);

public static class Archive
{
    /// <summary>One archive run (LTA-1). Returns the new message, or throws and leaves everything as it was.</summary>
    /// <param name="check">Off only to let DSS judge messages that this code refuses (H4 to H6).</param>
    public static async Task<Message> Run(byte[] bytes, TrustStore trust, IEnumerable<TimestampService> services, DateTime now, bool check = true)
    {
        var before = Validator.Validate(bytes, trust, now);
        if (check && before.Status is Status.Undetermined or Status.Invalid) throw new InputException($"Not archived. {before.Explanation}");

        var message = Signer.AddValidationData(before.Message!, trust, now);
        if (check && message.Timestamps is [.., var previous] && message.Timestamps.Count <= 2)
        {
            var chain = trust.Chain(message.Signer, message)!;
            var issuer = message.Timestamps.Count == 1 ? chain[1] : chain[^1];
            if (!message.Crls.Any(c => c.Value.ThisUpdate > previous.Time && c.Value.IsIssuedBy(issuer)))
                throw new InputException($"Too early: {issuer.Subject()} has not published a CRL since {previous.Time:u} ({(message.Timestamps.Count == 1 ? "LTA-2" : "LTA-3")}).");
        }
        message = await Signer.AddTimestamp(message, services, archive: true);

        if (!check) return message;
        var after = Validator.Validate(message.Bytes, trust, now);
        if (after.Status is Status.Undetermined or Status.Invalid) throw new InputException($"The result is not valid, so the original is kept. {after.Explanation}");
        if (!OnlyAppended(bytes, message.Bytes)) throw new InputException("The run changed existing bytes, so the original is kept.");
        return message;
    }

    /// <summary>True if the new version is the old one with a single insertion (LTA-6).</summary>
    public static bool OnlyAppended(byte[] old, byte[] updated)
    {
        var same = old.AsSpan().CommonPrefixLength(updated);
        return updated.Length > old.Length && old.AsSpan(same).SequenceEqual(updated.AsSpan(updated.Length - (old.Length - same)));
    }

    public static Schedule Next(Message message, TrustStore trust)
    {
        var (timestamps, chain) = (message.Timestamps, trust.Chain(message.Signer, message)!);
        var newest = trust.Chain(timestamps[^1].Signer, message)!;
        var expiry = newest.Min(c => c.NotAfter);
        var first = timestamps.Select(t => t.Signer).Concat(chain).MinBy(c => c.NotAfter)!;
        DateTime Earliest(DateTime a, DateTime b) => a < b ? a : b;
        DateTime Latest(DateTime a, DateTime b) => a > b ? a : b;

        // The first run needs a newer CRL of the issuing CA, which appears weekly. The second needs one of the root, which appears every six months.
        var (from, before) = timestamps.Count switch
        {
            1 => (timestamps[0].Time.AddDays(7), Earliest(timestamps[0].Time.AddMonths(12), expiry)),
            2 => (timestamps[1].Time.AddMonths(6), Earliest(chain[1].NotAfter, expiry)),
            _ => (DateTime.MinValue, expiry)
        };
        return new(first.Subject(), first.NotAfter, timestamps.Count == 1 ? from : Latest(from, before.AddMonths(-12)), before);
    }
}
