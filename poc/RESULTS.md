# Results

The design works. DSS 6.5.1, the EU reference validator, accepts the messages as `XAdES-BASELINE-LT`, also with timestamps from three qualified services. After archive runs it still accepts them in 2047, when all vendor certificates have expired. Both are with the default policy of DSS.

Three outcomes need a decision:

1. **H4 and H5 pass in DSS, although the proposal expects *indeterminate*.** LTA-2 and LTA-3 follow from the standard, but DSS does not enforce them.
2. **DSS ignores the invalidity date.** It accepts messages that were forged between the theft of a key and its revocation.
3. **The outcome depends on the validation policy.** D9 names DSS as the reference, but not a version or a policy.

## H1 to H9

DSS ran without network, with only the vendor roots and the test timestamp CA as trusted certificates. *Default* is the standard policy of DSS. *Strict* also enforces the age of CRLs; see [How DSS ran](#how-dss-ran). H1, H7 and H8 get the newer vendor CRL separately. "Passed" is TOTAL_PASSED.

| # | Case | Expected | DSS default | DSS strict | PoC validator |
|---|---|---|---|---|---|
| H1 | B-T, server certificate expired | Passed | Passed | Passed | Valid at signing |
| | the same, CRL without `expiredCertsOnCRL` | – | CERTIFICATE_CHAIN_GENERAL_FAILURE | the same | Undetermined |
| | B-LT, nothing supplied separately | – | Passed | Passed | Valid at signing |
| H2 | B-LT, issuing CA expired | Not certain | OUT_OF_BOUNDS_NO_POE | Passed | Undetermined |
| H3 | B-LT, timestamp certificate expired | Indeterminate | OUT_OF_BOUNDS_NOT_REVOKED | TRY_LATER | Undetermined |
| **H4** | Only CRLs older than the signature | Indeterminate | **Passed** | TRY_LATER | Undetermined |
| **H5** | No root CRL after the first run | Indeterminate | **Passed** | TRY_LATER | Undetermined |
| H6 | All runs on time, in 2045 | Passed | Passed | Passed | Valid at signing |
| | the same, timestamp CRL without `expiredCertsOnCRL` | – | Passed | REVOCATION_OUT_OF_BOUNDS_NO_POE | Undetermined |
| | the same, with the next timestamp CRL added after each run | – | Passed | REVOCATION_OUT_OF_BOUNDS_NO_POE | Valid at signing |
| | H6 with algorithm end dates enforced | – | CRYPTO_CONSTRAINTS_FAILURE_NO_POE | – | – |
| H7 | Revoked after the timestamp | Passed | Passed | Passed | Valid at signing |
| H8 | Revoked before the timestamp | Not passed | REVOKED_NO_POE | the same | Invalid, SIG-E06 |
| | **revoked after, but invalidity date before the timestamp** | – | **Passed** | **Passed** | Invalid, SIG-E06 |
| H9 | Only "document signing" as extended key usage | Accepted | Passed, no remark on it | the same | Valid |

A code such as REVOKED_NO_POE is the sub-indication of INDETERMINATE. `dss-output.jsonl` contains the complete output for each case.

### Why H4 and H5 pass

The difference is in EN 319 102-1, clause 5.6.2.2.4, step 2(c), *validation time sliding*. A validator goes back from the root to the server certificate. If the CRL at a level is not fresh, the control time moves back to the moment when that CRL was issued. In H4, that is before the signature existed, hence *indeterminate*.

- If the policy gives no maximum age, a CRL is fresh until its `nextUpdate` (clause 5.2.5.4). The proposal reasons from this rule, and section 10.4 describes it correctly.
- The default policy of DSS ignores freshness (`RevocationFreshness Level="IGNORE"`). The control time stays at the present, so an old CRL is sufficient.
- A stricter policy alone does not help. The standard lets the freshness check return FAILED, but in DSS 6.5.1 it returns INDETERMINATE, while `ValidationTimeSliding` waits for FAILED. The step therefore never takes effect. This looks like an error in DSS and has not been reported.

With that comparison corrected, H4 and H5 are indeterminate and H6 passes, exactly as the proposal predicts.

## Proposed changes to the proposal

| Where | Finding | Suggestion |
|---|---|---|
| D9, section 14 | H2, H4, H5 and H6 depend on the policy. | Name the DSS version and the policy. Publish the policy file with the certification tests. |
| LTA-2, LTA-3, 10.4 | Needed according to the standard, but not for DSS today. | Keep them: a message archived this way passes in both modes. Say that DSS does not enforce them, so DSS cannot be used to test them. |
| LTA-3 | A root publishes a CRL every six months. The second run is therefore possible only up to six months after the first. | Say so, as LTA-2 does for the first run. |
| Section 6.2 | The standard and DSS look only at the *revocation date*, not at the invalidity date. | State that receivers must also check the invalidity date, and that DSS is not decisive here. Setting the revocation date itself back would make DSS agree, but RFC 5280 (5.3.2) advises against a date before that of earlier CRLs. |
| TS-6, 7.2 | With enforced freshness, a timestamp whose certificate has expired counts only if its service still publishes CRLs with `expiredCertsOnCRL`. Clause 5.6.3.4, step 5(c), makes an exception for the signature, not for timestamps. No archive run can repair this. Sectigo's CRL has the extension, DigiCert's does not. Izenpe's does not either, but its timestamp certificate is itself on the trusted list, so its CRL is not needed. | Prefer services with this extension. Not a problem with the default policy. |
| LTA-5, SIG-3, profiles | DSS considers RSA of 3000 bits or more reliable until 1 January 2035 (it cites ETSI TS 119 312). After that it warns. If the policy enforces end dates, H6 is indeterminate. The proposal allows only RSA, and roots are valid for 20 years. | Mention this date in LTA-5. Decide in time which algorithm follows RSA, for signatures and for timestamps. |
| Profiles | DSS gives two warnings on every message: the server certificate does not have the expected key usage (the default policy wants *non-repudiation*), and it has no *authority information access*. The result remains Passed. | Accept the warnings, or adapt the profile. Whether that removes them has not been tested. |
| LTA-9 | The four results are not defined. | The PoC uses: *valid* – all certificates are still valid. *Valid at the time of signing* – one has since expired or been revoked, but the signature is proven to be older. *Undetermined* – that proof is missing. *Invalid* – a check failed. |
| SIG-E03 | SIG-5 has no check. A test that changed one character in the newest archive timestamp went unnoticed until the PoC checked this too. | Let SIG-E03 include that every timestamp names exclusive canonicalization. |

Confirmed: table 6 ("not guaranteed" for an expired issuing CA is H2: it depends on the policy), CRL-2 (H1 fails without it), and the sizes. B-T is 10 KB, B-LT 18 KB, and each archive run adds about 7 KB.

## Other tests

| Test | Result |
|---|---|
| ST-02 to ST-12, ST-14 | All pass. ST-11 and ST-12 also in DSS, in 2047: passed with archive runs, indeterminate without. This also holds for a 1.8 message (B-T). |
| One changed character at 40 places in each of: message, signed properties, signature, CRL, certificate, archive timestamp | Never accepted |
| Qualified timestamps from DigiCert Europe, Sectigo and Izenpe, 17 December 2026, one message each | DSS: `XAdES-BASELINE-LT`, TOTAL_PASSED, timestamp PASSED |
| 31 messages from an existing VISI 1.8 implementation (not in this folder) | As expected: SIG-E01 to E03 pass, E04 and E05 fail. They use the older `SigningCertificate`. |
| The demonstration in `README.md`, in Chromium | Works |

## Not tested

- ST-01 and ST-13, which need two real systems. Attachments (SIG-E08), SOAP, and confirmations.
- Archive runs with a real timestamp service: LTA-2 requires a CRL that appears a week later.
- Whether DSS considers the timestamps *qualified* (TS-3). That needs the trusted lists, and DSS ran offline. The certificates of the three services are on the Dutch and Spanish trusted lists with status *granted*, but the signatures of those lists were not verified.
- A switch to another algorithm (LTA-5) and evidence records.
- The queue of TS-7. The app shows that a message is waiting, but does not retry by itself.

## Deviations of the PoC

- The PoC validator accepts an archived CRL of a timestamp service that no longer publishes CRLs. The standard does not (see TS-6 above).
- In H2 it is stricter than DSS strict, because it does not use the shorter route of clause 5.5.4.
- The test timestamp service is run by the vendor itself (breaks TS-2), and private keys are ordinary files (breaks PKI-2 and PKI-3).

## How DSS ran

- **Default**: DSS 6.5.1 and its own policy, unchanged.
- **Strict**: `RevocationFreshnessNextUpdate` instead of `RevocationFreshness` for signatures and timestamps, plus the corrected comparison in `ValidationTimeSliding` (one line, see `dss-check/Dockerfile`). The current CRL of the test timestamp service is supplied, or for archived messages all current CRLs are appended, as a validator with network access would fetch them. This is a modified DSS, so these outcomes are our reading of the standard, not a verdict of DSS.
- **Algorithms**: `LevelAfterUpdate="FAIL"` instead of `WARN`.

`dotnet test tests` repeats all cases except the real timestamp services and the 31 messages.
