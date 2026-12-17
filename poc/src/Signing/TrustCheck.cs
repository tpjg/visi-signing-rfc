using System.Text.RegularExpressions;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.X509;

namespace Visi.Signing;

/// <summary>The automatic check of the trust repository (TR-5). Treats a submitted file purely as data (TR-6).</summary>
public static partial class TrustCheck
{
    [GeneratedRegex(@"^status/(?<vendor>[a-z0-9-]+)/(?<ca>(root|issuing)-\d+)\.(?<type>cer|crl)$")]
    private static partial Regex AllowedPath { get; }

    /// <summary>Returns the reason for refusal, or null if the file may be merged.</summary>
    public static string? Refuse(string trustDir, string path, byte[] submitted, DateTime now)
    {
        if (AllowedPath.Match(path) is not { Success: true } match) return "Only CRLs and issuing CA certificates in the status branch may change.";
        var (vendor, ca, isCrl) = (match.Groups["vendor"].Value, match.Groups["ca"].Value, match.Groups["type"].Value == "crl");
        var roots = new TrustStore(trustDir).Roots.Where(r => r.Vendor == vendor).Select(r => r.Certificate).ToList();
        var existing = Path.Combine(trustDir, path);
        try
        {
            if (!isCrl)
            {
                var cert = new X509Certificate(submitted);
                if (roots.Find(r => cert.IsIssuedBy(r)) is not { } root) return $"Not signed by a listed root of {vendor}.";
                return ca.StartsWith("root") ? "A root is added to the main branch, by people (TR-1)."
                    : cert.GetBasicConstraints() != 0 ? "Not a CA with path length 0."
                    : cert.GetKeyUsage() is not { } usage || !usage[5] || !usage[6] ? "The key usage is not certificate and CRL signing."
                    : cert.GetPublicKey() is not RsaKeyParameters { Modulus.BitLength: >= 3072 } ? "The key is not RSA with 3072 bits or more."
                    : cert.SigAlgName is not ("SHA-256withRSA" or "SHA-384withRSA" or "SHA-512withRSA") ? $"{cert.SigAlgName} is not allowed."
                    : cert.NotAfter > root.NotAfter || cert.NotAfter > cert.NotBefore.AddYears(10) ? "Valid for longer than ten years or than the root."
                    : cert.CrlUrl() != $"{Pki.Url}{vendor}/{Path.GetFileNameWithoutExtension(FileOf(trustDir, vendor, root))}.crl" ? "The CRL address is not that of the root CRL."
                    : File.Exists(existing) && !File.ReadAllBytes(existing).SequenceEqual(submitted) ? "An existing certificate cannot be replaced." : null;
            }
            var file = Path.Combine(trustDir, ca.StartsWith("root") ? $"main/vendors/{vendor}/{ca}.cer" : $"status/{vendor}/{ca}.cer");
            var crl = new X509Crl(submitted);
            return !File.Exists(file) || !crl.IsIssuedBy(new X509Certificate(File.ReadAllBytes(file))) ? $"Not signed by {vendor}/{ca}."
                : crl.NextUpdate <= now ? "The CRL has expired."
                : File.Exists(existing) && crl.Number().CompareTo(new X509Crl(File.ReadAllBytes(existing)).Number()) <= 0 ? "The CRL number is not higher than that of the current CRL." : null;
        }
        catch (Exception e) { return $"Unreadable: {e.Message}"; }
    }

    private static string FileOf(string trustDir, string vendor, X509Certificate root) =>
        Directory.GetFiles(Path.Combine(trustDir, "main/vendors", vendor), "*.cer").First(f => new X509Certificate(File.ReadAllBytes(f)).Equals(root));
}
