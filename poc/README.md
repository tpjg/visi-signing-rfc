# Proof of concept: signing VISI messages

Implements the proposal in `../visi-signing.typ`: signing, timestamps, certificates and CRLs, validation, and archive runs. `RESULTS.md` says which claims of the proposal hold according to DSS, the EU reference validator.

**Only for demonstration.** All private keys are ordinary files in `data/`. The local timestamp service is *test only*: it follows a simulated clock and is run by the vendor itself, which TS-2 forbids.

## Start and test

Needs the .NET 10 SDK. The tests also need Docker, which builds DSS on first use and downloads it from Maven Central.

```sh
dotnet run --project src/Web    # http://localhost:5080
dotnet test tests               # all tests, one to three minutes
```

| Command | What it does |
|---|---|
| `dotnet run --project src/Web -- init 2026-12-01` | Deletes all data and creates a new PKI that starts on that date. The app does this itself on first use. |
| `dss-check/check.sh data/app/archive/message-01-vendor-a.xml 2045-06-01T00:00:00Z` | Validates a message from the app with DSS, at a chosen date. Needs `jq`. |

## Demonstration (10 minutes)

1. **Sign.** Open the app and press *Sign*. The message is unchanged, apart from `id="signedData"`. The signature follows it and contains the timestamp, certificates and CRLs.
2. **Change one character.** Copy the result to *Validate* and press *Validate*: accepted. Change one letter in the message: SIG-E02.
3. **Wrong sender.** Restore the letter and enter `visi.vendor-b.example` as the host: SIG-E07.
4. **Real timestamp.** Sign with a qualified service, then run `dss-check/check.sh` on the file: `XAdES-BASELINE-LT`, `TOTAL_PASSED`. One message is enough: these services are not clearly free for business use.
5. **Revoke.** On *Archive*, move the clock by 1 day. On *Certificates and CRLs*, revoke vendor A's server certificate. A new message from vendor A is rejected with SIG-E06. The message from step 1 remains accepted, because its timestamp is earlier. From now on, the app offers only the test service.
6. **Decades later.** On *Archive*, press *Start over* and sign **two** messages with the test service.
   - Press *Archive run* for the first message: too early, because there is no CRL newer than the timestamp (LTA-2).
   - Press *To the next run* and then *Archive run*, for the first message only. Repeat until 2042.
   - The first message is *valid at the time of signing*, although the server certificate and the issuing CA have expired. The second became *undetermined* when the certificate of its timestamp expired.
7. **Ask DSS.** Run `check.sh` on both files with the date of the simulated clock: `TOTAL_PASSED` and `INDETERMINATE`.

## Where to look in the code

`src/Signing/` contains everything about signing and nothing about the web.

| File | Content |
|---|---|
| `Signer.cs` | Creates a signature and raises it to B-T, B-LT and B-LTA. Starts with a template that shows the complete XML. |
| `Message.cs` | Reads a signed message, calculates the input of a timestamp, and appends without changing existing bytes |
| `Validator.cs` | SIG-E01 to SIG-E07, and looking back in time (EN 319 102-1, clause 5.6) |
| `Archive.cs` | The archive run, and when it is needed |
| `Pki.cs`, `X509.cs` | Creates and reads certificates and CRLs |
| `Timestamps.cs`, `timestamp-services.json` | Timestamp services |
| `TrustStore.cs`, `TrustCheck.cs` | The trust repository, and its automatic check (TR-5) |

`src/Web/` contains one file per page. `tests/` contains `Hypotheses.cs` (H1 to H9) and `Scenarios.cs` (ST-02 to ST-12 and ST-14). `dss-check/` contains DSS.

Outside this proof of concept: attachments (SIG-E08), SOAP, and the pull requests of the trust repository.
