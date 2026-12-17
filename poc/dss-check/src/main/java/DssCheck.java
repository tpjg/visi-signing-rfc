import eu.europa.esig.dss.detailedreport.DetailedReport;
import eu.europa.esig.dss.enumerations.*;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.simplereport.SimpleReport;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.revocation.crl.ExternalResourcesCRLSource;
import eu.europa.esig.dss.validation.SignedDocumentValidator;
import eu.europa.esig.dss.validation.policy.ValidationPolicyLoader;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Validates message.xml in a folder with DSS, at a given date, and prints the result as JSON.
 * trusted/*.cer are the trust anchors. extra/*.crl are CRLs supplied separately. There are no online sources.
 * Options after the date:
 *   strict  a CRL is fresh until its nextUpdate (EN 319 102-1 clause 5.2.5.4), which the default policy ignores. Applies to signatures
 *           and timestamps. Only has its full effect with the patched class in /app/patch; see the Dockerfile.
 *   algorithms  an algorithm past its end date in the policy makes the result indeterminate, instead of giving a warning.
 *   detail  prints the detailed report to stderr.
 */
public class DssCheck {
    public static void main(String[] args) throws Exception {
        File folder = new File(args[0]);

        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        for (File f : files(folder, "trusted")) trusted.addCertificate(DSSUtils.loadCertificate(f));

        CommonCertificateVerifier verifier = new CommonCertificateVerifier();
        verifier.setTrustedCertSources(trusted);
        verifier.setAIASource(null);
        verifier.setOcspSource(null);
        List<File> extra = files(folder, "extra");
        verifier.setCrlSource(extra.isEmpty() ? null : new ExternalResourcesCRLSource(
            extra.stream().map(DssCheck::open).toArray(FileInputStream[]::new)));

        SignedDocumentValidator validator = SignedDocumentValidator.fromDocument(new FileDocument(new File(folder, "message.xml")));
        validator.setCertificateVerifier(verifier);
        validator.setValidationTime(Date.from(Instant.parse(args[1])));
        List<String> options = List.of(args).subList(2, args.length);
        String policy = new String(DssCheck.class.getResourceAsStream("/policy/constraint.xml").readAllBytes(), StandardCharsets.UTF_8);
        int revocation = policy.indexOf("<Revocation>");
        if (options.contains("strict")) policy = policy.substring(0, revocation).replace(
            "<RevocationFreshness Level=\"IGNORE\" Unit=\"DAYS\" Value=\"0\" />", "<RevocationFreshnessNextUpdate Level=\"FAIL\" />") + policy.substring(revocation);
        if (options.contains("algorithms")) policy = policy.replace("LevelAfterUpdate=\"WARN\"", "LevelAfterUpdate=\"FAIL\"");
        var reports = validator.validateDocument(ValidationPolicyLoader.fromValidationPolicy(
            new ByteArrayInputStream(policy.getBytes(StandardCharsets.UTF_8))).create());

        SimpleReport simple = reports.getSimpleReport();
        DetailedReport detailed = reports.getDetailedReport();
        String id = simple.getFirstSignatureId();
        String timestamps = simple.getSignatureTimestamps(id).stream()
            .map(t -> "{" + text("time", t.getProductionTime().toInstant()) + ", " + text("indication", t.getIndication()) + ", " + text("subIndication", t.getSubIndication()) + "}")
            .collect(Collectors.joining(", "));
        System.out.println("{" + String.join(", ",
            text("date", args[1]),
            text("mode", options.isEmpty() ? "default" : options.get(0)),
            text("format", simple.getSignatureFormat(id)),
            text("indication", simple.getIndication(id)),
            text("subIndication", simple.getSubIndication(id)),
            text("bestSignatureTime", simple.getBestSignatureTime(id) == null ? null : simple.getBestSignatureTime(id).toInstant()),
            list("errors", simple.getAdESValidationErrors(id)),
            list("warnings", simple.getAdESValidationWarnings(id)),
            "\"timestamps\": [" + timestamps + "]") + "}");
        if (options.contains("detail")) System.err.println(reports.getXmlDetailedReport());
    }

    private static List<File> files(File folder, String name) {
        File[] files = new File(folder, name).listFiles();
        return files == null ? List.of() : List.of(files);
    }

    private static FileInputStream open(File f) {
        try { return new FileInputStream(f); } catch (Exception e) { throw new IllegalStateException(e); }
    }

    private static String text(String name, Object value) {
        return "\"" + name + "\": " + (value == null ? "null" : quote(value.toString()));
    }

    private static String list(String name, List<eu.europa.esig.dss.jaxb.object.Message> messages) {
        return "\"" + name + "\": [" + messages.stream().map(m -> quote(m.getValue())).collect(Collectors.joining(", ")) + "]";
    }

    private static String quote(String s) {
        return "\"" + s.replace("\\", "\\\\").replace("\"", "\\\"") + "\"";
    }
}
