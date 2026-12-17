#import "template.typ": *
#import "figures.typ": components, layers, lifetimes

#show: spec.with(
  title: "VISI Signing and Trust",
  subtitle: "Signing, certificates, timestamps and long-term validity of VISI messages",
  short: "VISI Signing and Trust",
  version: "Draft 0.1 · 17 December 2026",
  meta: (
    ("Status", "Draft for discussion in the VISI expert committee"),
    ("Version", "0.1, 17 December 2026"),
    ("Intended for", "VISI 1.9, with a transition that can start under VISI 1.8"),
    ("Changes", "The section “Message Signing” in the chapter Message Communication"),
    ("Builds on", "nl-digigo/visi issues 96, 161 and 163"),
  ),
)

#heading(level: 1, numbering: none, outlined: false)[Abstract]

This document describes how VISI servers sign messages, how a receiver decides which signatures to trust, and how a signature stays verifiable for as long as an archive must be kept.

Every software vendor runs a small certificate authority (CA) of its own. DigiGO publishes the list of vendor root certificates, and that list defines what a "trusted issuer" is. Timestamps come from an independent, external service. Messages carry everything needed to validate them (XAdES-BASELINE-LT), and archives are renewed with archive timestamps (XAdES-BASELINE-LTA) before the certificates they depend on expire.

No vendor needs an eIDAS certificate on its servers. The eIDAS requirement applies only to the timestamp service, which vendors call over the internet.

#heading(level: 1, numbering: none, outlined: false)[Status of this document]

This is a proposal, not part of the VISI standard. @decisions lists the decisions it asks of the committee. Requirements have fixed identifiers, such as PKI-1, to make them easy to refer to in discussion. Addresses that end in `.example` are placeholders.

#[
  #show outline.entry: set block(above: 0.55em)
  #outline(depth: 1)
]

#pagebreak(weak: true)

= Introduction

== The problem

VISI messages record agreements, sometimes for decades. A signature has to answer three questions, also long after the project has ended:

+ Has this message changed since it was sent?
+ Which server sent it, and did that server's certificate deserve trust?
+ When was it signed?

The published text asks for XAdES-B-LT and "a trusted certificate from a trusted issuer, not a testing certificate". It does not say who a trusted issuer is, how a receiver finds out that a certificate was revoked, or what happens to an archive when certificates expire.

== What has been decided so far <history>

#sheet(
  columns: (6.2em, 1fr),
  head[When][Decision or proposal],
  [2021 @i96], [Level XAdES-B-LT. A production certificate must be traceable to a trusted issuer of certificates.],
  [Nov 2023 @min23], [For 1.7, vendors may deviate from eIDAS certificates, because getting such a private key onto a vendor's server proved "very complex to impossible". Vendors share a list of trusted public keys, which a more advanced PKI is expected to replace. Timestamps come from an independent service. Hosting your own timestamp server is not allowed, because it would make backdating possible. One vendor reserved its position on this last point.],
  [Dec 2023 @i96], [One key pair per software package, so at most four public keys to accept, next to eIDAS keys. Confirmations are to be signed as well, and to contain the signature value of the received message.],
  [Jan 2026 @i161], [Proposal: RFC 3161 timestamps from an eIDAS-qualified provider.],
  [Dec 2026], [VISI 1.8 uses XAdES-BASELINE-T. The certification tests ask for an active certificate, meaning not expired and not valid only from a future date.],
  [Open], [What to do when the timestamp service is unavailable @i163, and what to do when an imported archive contains a signature that can no longer be validated (note in test case TC117).],
)

This proposal supplies the "more advanced PKI", keeps the rule that timestamps are independent, and answers both open questions.

== Goals

- A receiver can decide automatically whether to trust a signature.
- A signature remains verifiable after certificates expire, vendors stop, or keys leak.
- No vendor depends on another vendor, and none can sign on behalf of another.
- Vendors can build it with standard components and at low cost.

== Outside the scope

- *Signatures of persons.* A signature shows which server sent a message, not which user pressed the button.
- *Encryption.* TLS protects the transport.
- *Signed confirmations.* @security explains the remaining risk and recommends a follow-up.

= Conventions and terms

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be interpreted as described in BCP 14 @bcp14 when, and only when, they appear in capitals.

#sheet(
  columns: (9.5em, 1fr),
  head[Term][Meaning],
  [Certificate], [A public key with a name and a validity period, signed by an issuer.],
  [CA], [Certificate authority: a key that signs certificates and revocation lists.],
  [Root CA], [The top of a vendor's chain. Its certificate is signed by itself.],
  [Issuing CA], [The CA below the root that signs server certificates. Also called the intermediate CA.],
  [CRL], [Certificate revocation list: a small file, signed by a CA, that lists its revoked certificates.],
  [Timestamp], [A signed statement by a timestamp service that a given hash existed at a given time (RFC 3161 @rfc3161).],
  [B-T, B-LT, B-LTA], [Levels of XAdES: with a timestamp; plus validation data; plus archive timestamps @xades.],
  [Archive run], [Adding the current validation data and a new archive timestamp to a stored message.],
  [PSB], [The project-specific message that lists organisations and their SOAP server addresses.],
)

= Overview

== Two signatures, two keys

A signed message contains two signatures. They answer different questions and are made by different parties.

#figure(
  caption: [The two signatures in a message],
  sheet(
    columns: (8.5em, 1fr, 1fr),
    head[][Message signature][Signature timestamp],
    [Made by], [The sending server, with its own key], [An external timestamp service, with its key],
    [Signs], [The hash of the message and of the signature properties], [The hash of the message signature, plus the time],
    [Proves], [The message has not changed since this server signed it], [The message signature existed at that moment],
    [Does not prove], [When it was signed], [Anything about the content, the sender or its certificate],
  ),
)

They need different keys *and* different parties. A vendor that controlled both could alter an old message, sign it again and give it the old date. With an independent timestamp, an altered message always carries the later, true date.

== Components

#figure(caption: [Components and their relations], components) <fig-components>

#sheet(
  columns: (9.5em, 1fr),
  head[Party][Responsible for],
  [DigiGO], [The trust repository, its address, and approval of vendor roots],
  [Vendor], [Its root and issuing CA, its CRLs, the certificates of its customers' servers, and an agreement with timestamp services],
  [Server operator], [The signing key of the server. This is the vendor for hosted servers, and the customer for a self-hosted server.],
  [Archive holder], [The archive runs. Every party that keeps an archive does this for its own copy.],
)

== How it works together

*Once, for each vendor*

+ The vendor creates a root CA and an issuing CA. DigiGO verifies the root and adds it to the trust repository.
+ The vendor arranges two timestamp services.
+ Each server generates a key and receives a certificate from the issuing CA.

*For every message*

#enum(start: 4)[The sending server signs the message.][A timestamp service signs the time.][The server adds its certificates and CRLs, and sends the message.][The receiving server checks the signature, the timestamp, the chain up to a listed root, the CRLs, and whether the certificate belongs to the sending organisation. It then confirms or rejects the message.]

*In the background*

#enum(start: 8)[Every week, the vendor publishes a new CRL. Receivers fetch the CRLs daily.][Within a year, the archive holder adds a first archive timestamp to each message, and later a new one before the previous one expires.]

= Certificates of the vendor <pki>

== Hierarchy

#req("PKI-1")[Each vendor MUST have a root CA and at least one issuing CA. Server certificates MUST be signed by an issuing CA, never by the root.]
#req("PKI-2")[The root key MUST be kept offline. It is needed only to sign issuing CAs and, twice a year, the root CRL.]
#req("PKI-3")[The issuing CA key MUST be kept in a key management service or a hardware security module from which it cannot be exported. It MUST NOT be present on a VISI server.]
#req("PKI-4")[A VISI server MUST have an ordinary server certificate and MUST NOT have a CA certificate. A compromised server that has a CA could issue certificates and declare itself "not revoked".]

The issuing CA makes recovery possible. If its key leaks, the offline root revokes it and signs a new one, without other vendors having to approve a new root.

== Profiles

#figure(
  caption: [Certificate profiles],
  sheet(
    columns: (8.2em, 1fr, 1fr, 1fr),
    head[][Root CA][Issuing CA][Server certificate],
    [Key], [RSA 4096], [RSA 3072 or more], [RSA 3072 or more],
    [Signature], [SHA-256 or stronger], [SHA-256 or stronger], [SHA-256 or stronger],
    [Valid for], [20 years], [10 years], [At most 13 months],
    [Replace after], [10 years], [5 years], [Yearly],
    [Basic constraints], [CA, path length 1], [CA, path length 0], [Not a CA],
    [Key usage], [Sign certificates, sign CRLs], [Sign certificates, sign CRLs], [Digital signature],
    [Extended key usage], [None], [None], [Document signing only (RFC 9336)],
    [Subject], [Vendor], [Vendor], [Organisation that operates the server],
    [Alternative name], [None], [None], [DNS name of the SOAP server],
    [CRL address], [None], [Root CRL], [Issuing CA CRL],
  ),
) <profiles>

#req("PKI-5")[Certificates MUST follow @profiles. A certificate MUST NOT be valid for longer than the certificate of its issuer.]
#req("PKI-6")[The DNS name in a server certificate MUST equal the host name in the SOAP server URL of the organisations on that server. A wildcard for one label, such as `*.visi.vendor-a.example`, MAY be used within a domain that the vendor controls.]
#req("PKI-7")[A signing certificate MUST NOT be used for TLS, and a TLS certificate MUST NOT be used for signing.]
#req("PKI-8")[There is one signing certificate per server, also when the server hosts several organisations.]
#req("PKI-9")[For a self-hosted server, the customer generates the key and sends the vendor only a certificate signing request. The vendor MUST verify who controls the server name before signing, and MUST NOT generate or receive the private key.]

RSA is chosen over elliptic curves because the published text describes validation with RSA and the known implementations use it. Short-lived server certificates limit the damage of a leaked key. They do not shorten the life of a signature (@archive).

= Trust repository <trust>

== Principle

DigiGO maintains a public Git repository, separate from that of the standard, for example `nl-digigo/visi-trust`.

#note[Definition of "trusted issuer"][A trusted issuer is an issuing CA that is signed by a vendor root listed in the trust repository and that is not revoked.]

The repository contains two kinds of files with opposite rules.

#sheet(
  columns: (8.5em, 1fr, 1fr),
  head[][Roots and vendor data][Issuing CA certificates and CRLs],
  [Protected by], [People: a root cannot prove that it deserves trust], [The signature: only the vendor's own CA can make a valid file],
  [Changes], [Rarely], [CRLs weekly],
  [Approval], [Two approvals by DigiGO], [Automatic, after a check],
  [Branch], [`main`], [`status`],
)

```
main                                      status
├── vendors/                              ├── vendor-a/
│   ├── vendor-a/                         │   ├── issuing-1.cer
│   │   ├── vendor.json                   │   ├── issuing-1.crl
│   │   └── root-1.cer                    │   └── root-1.crl
│   └── vendor-b/ …                       └── vendor-b/ …
└── timestamp-issuers.json
```

== Roots

#req("TR-1")[A root MUST be added, changed or withdrawn only with the approval of two people appointed by DigiGO.]
#req("TR-2")[Before approval, DigiGO MUST verify the SHA-256 fingerprint of the root with the vendor over a second channel: in person, or by calling a number that is already known. The vendor MUST prove possession of the key by signing a value that DigiGO chooses.]
#req("TR-3")[A root MUST never be deleted. `vendor.json` records from when it is trusted and, if applicable, from when it is not. Archives depend on this history.]
#req("TR-4")[A server MUST NOT start trusting a new root merely because the repository changed. The vendor of the receiving software MUST confirm the change, for example by including it in an update.]

== Issuing CAs and CRLs

A vendor submits a new file as a pull request from its own copy (fork) of the repository and needs no write access. A check merges the request automatically.

#req("TR-5")[The check MUST accept a file only if all of the following hold:
  + the pull request changes only files in the `status` branch
  + the file is signed by the vendor's CA to which its path belongs
  + a CRL has a higher number than the CRL it replaces, and has not expired
  + an issuing CA certificate follows @profiles.]
#req("TR-6")[The check MUST treat submitted files purely as data and MUST NOT run code from the pull request.]
#req("TR-7")[CA private keys MUST NOT be stored in the repository or in its automation.]

It does not matter who submits a CRL. The signature is the authorisation, which is why code owners and weekly approvals are unnecessary for these files. The public history also shows when each CRL appeared, so a vendor cannot quietly backdate a revocation.

== Addresses

#req("TR-8")[The files MUST be published at a permanent address under a domain that DigiGO controls, for example `http://trust.visi.example/vendor-a/issuing-1.crl`. This address is written into every certificate and has to outlive the choice of hosting.]
#req("TR-9")[CRLs MUST be available over plain `http`. They are protected by their own signature, and some platforms, including .NET on Linux, skip CRL addresses that start with `https`.]

GitHub Pages can publish the `status` branch under such a domain. GitHub's own addresses are not suitable, because they redirect to `https`.

= Revocation <revocation>

== Publication

#figure(
  caption: [Publication of CRLs],
  sheet(
    columns: (10em, 1fr, 8em, 8em),
    head[CRL][Covers][Published][Valid for],
    [Issuing CA], [Server certificates], [Weekly], [14 days],
    [Root CA], [Issuing CAs], [Every 6 months], [12 months],
  ),
) <crls>

#req("CRL-1")[Vendors MUST publish CRLs according to @crls, and MUST publish a new CRL immediately after a revocation.]
#req("CRL-2")[A revoked certificate MUST stay on the CRL after it expires, and the CRL MUST state this with the extension `expiredCertsOnCRL`. Otherwise a validator cannot tell whether an expired certificate had been revoked.]
#req("CRL-3")[A receiving server MUST fetch the CRLs at least daily, and MUST NOT wait until its cached copy expires.]
#req("CRL-4")[If a receiving server has no valid CRL for an issuer, it MUST hold messages from that issuer and alert its operator. It MUST NOT treat the certificate as valid.]

Few revocations are expected. A short validity still matters, because it is the longest time that a receiver might rely on an outdated CRL. Two weeks with weekly publication tolerates one missed run.

OCSP is not used. With a few dozen certificates per vendor, a CRL is a file of about half a kilobyte, while OCSP would add a permanently available service with a key of its own.

== A leaked key

+ The server operator informs the vendor, and the vendor informs the other vendors *by phone*. A CRL is noticed only at the next fetch.
+ The vendor revokes the certificate with the reason "key compromise" and the earliest moment at which the key may have been misused (the invalidity date), and publishes the CRL.
+ Receivers fetch the CRL at once. They reject messages whose timestamp is later than the invalidity date.
+ Messages that were already accepted and have a timestamp after the invalidity date are checked with the sender.

Messages with an earlier timestamp remain valid. The holder of a stolen key cannot backdate a signature, because the timestamp service does not cooperate. If the key of an issuing CA leaks, the root revokes that CA, and all its server certificates are replaced.

= Timestamps <timestamps>

== Requirements

#req("TS-1")[Every message signature MUST have a timestamp according to RFC 3161, with SHA-256 or stronger.]
#req("TS-2")[The timestamp service MUST be independent of the parties that exchange the message and of their software vendors.]
#req("TS-3")[The service MUST be qualified under eIDAS at the moment of the timestamp, according to the trusted list of an EU member state.]
#req("TS-4")[A vendor MUST configure at least two services, from different companies.]
#req("TS-5")[A vendor MUST have an agreement with the services it uses in production, or written confirmation that this use is allowed.]
#req("TS-6")[DigiGO keeps a list of accepted timestamp issuers in the trust repository (`timestamp-issuers.json`), with the certificate of each issuer and the period in which it was qualified. Changes need the same approval as a root. A receiver MUST accept timestamps from every issuer on this list, whichever service it uses itself.]

The list spares every vendor from processing the European trusted lists, and it preserves the history that archives need.

A qualified timestamp has a legal presumption of accuracy of the time and integrity of the data (eIDAS, article 41 @eidas). It does not require a qualified key on the VISI server, which was the obstacle in 2023. The service receives a hash and learns nothing about the message.

== Available services <services>

On 17 December 2026, each service below returned a valid timestamp for random data without an account. "Qualified" means that the signing certificate or its issuer has the status "granted" for qualified timestamps on a national trusted list. @measurement describes the method.

#figure(
  caption: [Timestamp services tested on 17 December 2026],
  sheet(
    columns: (1.25fr, 1.55fr, 4.6em, 5.2em, 1.6fr),
    head[Service][Address][Qualified][Certificate expires][Published conditions],
    [DigiCert Europe (QuoVadis), NL], [`ts.quovadisglobal.com/eu`], [Yes, since 26-11-2026], [18-09-2028], [Subscribers hold a service contract. Fees may be charged. @dcpps],
    [Sectigo (Europe), ES], [`timestamp.sectigo.com` `/qualified`], [Yes], [02-08-2034], [Offered on a public page. Fees may be charged. @sectigo],
    [Izenpe, ES], [`tsa.izenpe.com`], [Yes], [06-03-2029], [Monthly limit, paid above it. Contact Izenpe. @izenpe],
    [ACCV, ES], [`tss.accv.es:8318/tsa`], [Yes], [25-02-2029], [Free for private persons only. Professional use is paid. @accv],
    [Belgian federal government (BOSA), BE], [`tsa.belgium.be/connect`], [Yes], [09-12-2028], [Free for non-commercial use, with volume limits. No guarantee of availability. @bosa],
    [DigiCert Global, US], [`timestamp.digicert.com`], [No], [04-11-2037], [Not found],
  ),
) <tab-services>

#open("Reachable is not the same as free to use")[None of the qualified services clearly offers unlimited free use to businesses. They respond without an account, but their conditions mention contracts, limits or fees, or exclude commercial use. The committee could approach one or two providers on behalf of all vendors.]

*Suggested starting point:* DigiCert Europe (QuoVadis) and Sectigo as first and second choice, in either order. They are different companies. DigiCert Global is not suitable as a backup for QuoVadis: both belong to DigiCert, and it is not qualified. For archive timestamps, the late expiry of Sectigo's certificate is an advantage (@archive).

The Belgian service is run by the government itself. Its conditions state that it is intended for non-commercial use, that it may be interrupted or stopped at any time, and that access may be refused when volumes are too high. A vendor would therefore need BOSA's confirmation before using it (TS-5), and SHOULD NOT depend on it as its first or second service.

== When no service is available <unavailable>

#req("TS-7")[If the first service does not respond, the sending server MUST try the next one. If none responds, it MUST queue the message and retry. It MUST NOT send the message without a timestamp.]
#req("TS-8")[The user MUST be able to finish and submit the message as usual. The software MUST show that it is waiting for a timestamp and has not been sent yet.]
#req("TS-9")[The time of sending is the time of the timestamp. Periods that start when a message is sent, such as the wait for a confirmation, MUST start from there.]

This answers issue 163 @i163: the user can always submit a message, and a short outage only delays its delivery. With two independent services, a long outage is unlikely.

= Signature <signature>

== Level

#req("SIG-1")[A VISI 1.9 message MUST have a signature of level XAdES-BASELINE-LT according to EN 319 132-1 @xades. VISI 1.8 messages have level XAdES-BASELINE-T.]

#sheet(
  columns: (4.5em, 1fr, 1fr),
  head[Level][Adds][In VISI],
  [B-T], [Message signature and timestamp], [Exchange in 1.8],
  [B-LT], [Certificates and CRLs, so that validation needs no external sources], [Exchange in 1.9],
  [B-LTA], [Archive timestamps, so that validation remains possible after certificates expire], [Archive, for 1.8 and 1.9],
)

== Placement and algorithms

#req("SIG-2")[The message root MUST have the attribute `id="signedData"`. The `Signature` element MUST directly follow the message root and MUST NOT be placed inside it.]
#req("SIG-3")[The signature MUST have two references: to the message root and to the signed properties. Both MUST use exclusive canonicalization and SHA-256 or stronger. The signature algorithm MUST be RSA with SHA-256 or stronger.]
#req("SIG-4")[The signed properties MUST contain `SigningTime`, `SigningCertificateV2` and `DataObjectFormat`. `SigningCertificate`, the older variant, MUST NOT be used: the baseline profile excludes it.]
#req("SIG-5")[Every timestamp element MUST name exclusive canonicalization as its method. Otherwise the hash depends on the surrounding SOAP envelope, and the timestamp fails once the message is in an archive.]
#req("SIG-6")[Attachments are not signed separately. The `checksum` of each attachment in the signed message binds the file.]

The published text contradicts itself on what is signed: its prose signs `parseMessage` and places the signature after it, while its example places the signature directly after the message root. SIG-2 follows the example. An archive stores messages without `parseMessage`, so only a signature over the message root can still be validated there.

The promoted XSD does not declare the `id` attribute on the message root. The XSD needs to allow it, or receivers that validate strictly will reject every signed message.

== Validation data

#req("SIG-7")[The sender MUST include the certificates of its issuing CA and root, the current CRLs of both, and the certificates and CRLs needed to validate the timestamp.]

This adds about 8 KB to a message. The largest part consists of certificates and CRLs that are the same in every message. The benefit is that a receiver or an archive can validate without fetching anything from an address supplied by an unknown party. @example shows the structure.

= Sending and receiving <exchange>

== Sending

+ Build the message, including the checksum of every attachment.
+ Sign the message root and the signed properties.
+ Request a timestamp for the signature. Handle an outage as described in @unavailable.
+ Add the certificates and CRLs.
+ Validate the result with the same code that handles incoming messages.
+ Store the exact bytes, and send those bytes.

#req("EX-1")[Sender and receiver MUST store the signed message exactly as it was sent or received. Parsing it and writing it out again can break the signature.]

== Receiving <receiving>

#req("EX-2")[The receiver MUST perform the checks in @checks in this order, stop at the first failure, and report the code in the confirmation.]

#figure(
  caption: [Checks on receipt],
  sheet(
    columns: (4.6em, 1fr, 1.15fr),
    head[Code][Check][Remarks],
    [SIG-E01], [There is exactly one signature, directly after the message root, and exactly one element with `id="signedData"`], [The element that is processed has to be the element that was signed],
    [SIG-E02], [The message signature and both references are correct], [The message has not changed],
    [SIG-E03], [The timestamp is correct, comes from an accepted service, and is not in the future], [Allow five minutes of clock difference],
    [SIG-E04], [The certificate chain leads to a listed vendor root], [],
    [SIG-E05], [The server certificate was valid at the time of the timestamp], [Not at the time of receipt],
    [SIG-E06], [No certificate in the chain was revoked at the time of the timestamp], [Use the latest CRL, not only the embedded one],
    [SIG-E07], [The server certificate belongs to the sending organisation], [See EX-3],
    [SIG-E08], [Every attachment is described in the message and matches its checksum], [],
  ),
) <checks>

#req("EX-3")[The sending organisation MUST be derived from the signed message. Its SOAP server URL MUST be taken from the PSB *that the receiver has stored*, and its host MUST match the server certificate. The SOAP header MUST NOT be used for this, because it is not signed.]
#req("EX-4")[A receiver MUST remember which vendor's CA issued the certificate of each host. If another vendor's CA turns up for that host, the receiver MUST reject the message until an operator approves the change. Otherwise one vendor could sign on behalf of another vendor's server.]
#req("EX-5")[An unknown or expired certificate leads to immediate rejection with the corresponding code. The receiver SHOULD NOT hold the message: a late approval would leave the two parties with a different view of whether the message was delivered.]
#req("EX-6")[A message that was already received MUST NOT be processed again, even when it is correctly signed.]

To avoid rejections at the first message, software SHOULD check the certificate of every server in a PSB when it is imported.

= Long-term validity <archive>

== Why signatures age

A signature itself does not change, but the proof around it weakens. After a certificate expires, nobody vouches any longer that its key is safe. Somebody who then obtains the old key could make new "old" evidence. The remedy is to prove, *while everything is still valid*, that the evidence already existed.

That is what an archive timestamp does. It is standardised: EN 319 132-1, clause 5.5.2, defines the element `ArchiveTimeStamp`, and level XAdES-B-LTA requires it @xades. Its validation is described in EN 319 102-1, clause 5.6 @validation.

#figure(caption: [Each archive timestamp covers everything that was added before it], layers) <fig-layers>

== What happens when a certificate expires

#figure(
  caption: [Effect of expiry on a signature that was valid when it was made],
  sheet(
    columns: (1.3fr, 1fr, 1fr, 1fr),
    head[What expires][B-T (1.8)][B-LT (1.9)][B-LTA (archive)],
    [Server certificate], [Valid, if the CRL still covers expired certificates (CRL-2)], [Valid], [Valid],
    [Issuing CA], [Not guaranteed], [Not guaranteed], [Valid],
    [Root CA], [Valid while the root stays listed (TR-3)], [Valid while the root stays listed], [Valid while the root stays listed],
    [Certificate of the timestamp service], [Undetermined], [Undetermined], [Valid, if the next archive timestamp was made in time],
  ),
) <tab-expiry>

So when an issuing CA is about to expire, its old signatures are not signed again. The archive adds a timestamp to prove that the signatures, certificates and CRLs already existed while that CA was still valid. After that, its expiry no longer matters.

In practice, the certificate of the *timestamp service* is usually the first to expire. Those of the services in @tab-services expire between 2028 and 2037.

"Not guaranteed" means that validators may differ. The standard requires proof that the CRL existed before its issuer's certificate expired (EN 319 102-1, clause 5.6.2.4.4), and an archive timestamp provides that proof. "Undetermined" is the formal result INDETERMINATE: the signature is not proven false, but no longer proven valid either.

== Archive run <run>

#req("LTA-1")[An archive run MUST consist of these steps, for each message:
  + Validate the signature and all existing timestamps. If this fails, change nothing and report the message.
  + Collect the current CRL of every CA in the message whose certificate has not expired: the vendor's CAs and those of all timestamps.
  + Append the certificates and CRLs that are not yet present.
  + Request a timestamp over the complete signature, including all earlier timestamps and validation data. @imprint shows the result and defines the exact input.
  + Append it as a new `ArchiveTimeStamp`.
  + Validate the result, and check that all earlier bytes are still present and unchanged. Only then replace the stored file.]

An archive run needs no key of the sender or of a vendor. Any archive holder can therefore perform it, even when the vendor no longer exists.

== When to run <when>

#req("LTA-2")[The *first run* MUST take place within 12 months after the signature timestamp, and in any case before a certificate in the chain of that timestamp expires. It MUST include a CRL of the issuing CA that was issued *after* that timestamp. With weekly CRLs, this is possible after about one week.]
#req("LTA-3")[The *second run* MUST include a root CRL that was issued after the first run, and MUST take place before the issuing CA expires.]
#req("LTA-4")[Each *following run* MUST take place before the first certificate in the chain of the newest archive timestamp expires, and SHOULD take place at least 12 months before that.]
#req("LTA-5")[An additional run MUST take place before an algorithm in use is no longer considered safe, using a stronger algorithm.]

The order of the first two runs follows from the validation rules. A validator that looks back goes from the root down to the server certificate. At each step it accepts only a CRL that demonstrably existed before the CRL of the level above was issued, and it accepts the signature only if it existed before the CRL of the issuing CA (EN 319 102-1, clauses 5.6.2.2 and 5.6.2.4). The CRL that the sender includes is usually a few days *older* than the signature. That is sufficient on receipt, but not for a strict validation decades later. LTA-2 and LTA-3 are derived from the text of the standard and still have to be confirmed with a validator (@decisions).

#figure(
  caption: [Example of a message from March 2027. Blue: the vendor's certificates. Sand: certificates of the timestamp services, with their expiry. Each archive timestamp starts before the previous one ends.],
  lifetimes,
) <fig-lifetimes>

== Archives

#req("LTA-6")[In an archive, the message root and everything present in the signature at export MUST remain unchanged, byte for byte. Archive timestamps MAY be appended to the unsigned properties.]
#req("LTA-7")[Two copies of a message MUST be compared on the message and the message signature. The archive timestamps of two parties normally differ.]
#req("LTA-8")[An export SHOULD be preceded by an archive run. An export MUST include the vendor roots and the history from the trust repository that its messages depend on.]
#req("LTA-9")[An import MUST accept messages whose signature can no longer be validated, and MUST store and show the result per message: *valid*, *valid at the time of signing*, *undetermined* or *invalid*.]

LTA-6 clarifies the word "unchanged" in test cases TC113 and TC117. LTA-9 fills in the behaviour that TC117 leaves open: a project must remain readable even if the evidence for some messages is incomplete.

== Messages from VISI 1.8

A 1.8 message has level B-T and contains no CRLs. An archive can still raise it to B-LTA as long as the certificates of its timestamp are valid and the CRLs are available. Messages from a vendor that already uses its own CA (@transition) can therefore reach the same level as 1.9 messages.

A message that was signed with a certificate that *had already expired* cannot be repaired: the standard requires the timestamp to be made before the signing certificate expires (EN 319 132-1, clause 6.3, requirement o). An archive timestamp can then prove only that the message existed in this form.

== Large archives

One run takes one timestamp request per message. For an archive with tens of thousands of messages, that may exceed the limits of a timestamp service. An evidence record solves this: it combines the hashes of many messages in a hash tree and needs one timestamp for all of them (RFC 4998, RFC 6283 and ETSI TS 119 132-3 @ers). It is also more complex to build, and less widely supported. Each run also adds roughly 10 KB to a message. This proposal nevertheless starts with one timestamp per message. @decisions lists evidence records as an open point.

= Replacing certificates <renewal>

#figure(
  caption: [Planned replacement],
  sheet(
    columns: (8em, 1fr, 1fr),
    head[Certificate][What the vendor does][What other parties do],
    [Server, yearly], [Issues a new certificate at least 30 days before expiry. The server switches when it is ready.], [Nothing],
    [Issuing CA, every 5 years], [Signs a new issuing CA with the root and submits it to the trust repository. The old CA issues no more certificates but continues to publish CRLs until it expires.], [Nothing: the automatic check accepts it],
    [Root, every 10 years], [Submits a new root at least 12 months before using it. The old root continues to publish its CRL until it expires.], [DigiGO approves the root, and other vendors confirm it (TR-4)],
  ),
)

#req("REN-1")[Software MUST warn its operator 60 and 30 days before a server certificate expires. A server MUST NOT sign with an expired certificate.]
#req("REN-2")[When a CA stops, it MUST publish a last CRL with the date `99991231235959Z`, which RFC 5280 reserves for "no expiry". The trust repository keeps that CRL available.]

Archives need no action when a CA is replaced, provided that the runs in @when take place on time. Because an issuing CA is valid for ten years and is used for only five, there are always at least five years to do this.

If a vendor stops, the last CRL and the listed root remain in the trust repository, and its old messages stay verifiable.

= Security considerations <security>

/ Trust repository: Whoever can add a root can create trusted servers. This is why roots need two approvals (TR-1), a check over a second channel (TR-2) and confirmation by each vendor (TR-4). Someone who takes over the repository can withhold CRLs, but cannot forge them.
/ Vendors as CA: A vendor can issue certificates for any name. EX-3 and EX-4 limit what it can do with them: a certificate from the wrong vendor is rejected for a known host.
/ Operators: An administrator with access to a signing key can alter a message and sign it again, as issue 161 notes. The external timestamp then shows the later date. This holds only as long as TS-2 is met.
/ PSB: The PSB determines which server belongs to which organisation. A changed server address in a new PSB MUST therefore be confirmed by a person before it takes effect.
/ SOAP header: The header is not signed. A receiver MUST send confirmations only to addresses from the stored PSB, never to an address that appears only in the header.
/ Confirmations: Confirmations are not signed. Whoever knows the `UniqueID` of a message can forge its confirmation. The committee decided in 2021 and 2023 to sign them @i96. The published text mentions this but does not specify how, and notes that archives do not support it yet. Until this is settled, servers SHOULD restrict access by IP address or use mutual TLS.
/ XML processing: Receivers MUST refuse document type definitions, and MUST limit which transforms and algorithms they accept to those in @signature.
/ Meaning: A signature identifies a server. Contracts should not describe it as the signature of a person.

= Privacy considerations

Timestamp services receive only hashes. CRLs contain only serial numbers and dates. Server names appear in certificates, which only the parties to a project receive. They are not listed in the public trust repository, because such a list would amount to a public customer list. `vendor.json` contains role-based contact details and no names of persons.

= Conformance <conformance>

These tests can be added to the certification. The reference validator is the open-source Digital Signature Service (DSS) of the European Commission @dss, configured with the vendor roots.

#sheet(
  columns: (4em, 1fr, 1fr),
  head[Test][Situation][Expected],
  [ST-01], [Message with attachment, exchanged between two vendors], [Accepted. DSS reports XAdES-BASELINE-LT.],
  [ST-02], [One character in the message is changed], [Rejected, SIG-E02],
  [ST-03], [Signature placed inside the message (TC114)], [Rejected, SIG-E01],
  [ST-04], [Expired server certificate], [Rejected, SIG-E05],
  [ST-05], [Certificate revoked before the timestamp], [Rejected, SIG-E06],
  [ST-06], [Certificate revoked after the timestamp], [Accepted],
  [ST-07], [Certificate from a CA that is not listed], [Rejected, SIG-E04],
  [ST-08], [Valid certificate of vendor B for a host of vendor A], [Rejected, SIG-E07],
  [ST-09], [First timestamp service unavailable], [Second service used, message accepted],
  [ST-10], [All timestamp services unavailable], [Message queued, and sent after recovery],
  [ST-11], [Archive run on 1.8 and 1.9 messages], [DSS reports XAdES-BASELINE-LTA. Signed bytes unchanged.],
  [ST-12], [Validation at a date after all certificates except the newest timestamp's have expired], [Valid with the runs of @when, undetermined without them],
  [ST-13], [Import of an archive with an undetermined signature], [Imported, status shown],
  [ST-14], [CRL submitted with an older number, or signed by another vendor], [Refused by the check of the trust repository],
)

= Transition <transition>

#sheet(
  columns: (7em, 1fr),
  head[Phase][Steps],
  [*Phase 1* \ during 1.8], [DigiGO sets up the trust repository. Vendors set up a root, an issuing CA and CRLs, and sign at level B-T with a certificate from that chain. The repository replaces the list of public keys agreed for 1.7.],
  [*Phase 2* \ overlap], [A vendor without a CA MAY list its existing server certificate in `vendor.json`, provided that it has not expired. This exception has an end date that the committee sets.],
  [*Phase 3* \ from 1.9], [Messages have level B-LT. Receivers perform all checks in @checks.],
  [*Phase 4* \ archives], [Archive holders perform the first run on all 1.8 and 1.9 messages.],
)

Phase 1 changes nothing in the message format. Vendors that start now need only add validation data for 1.9.

Some current implementations write `SigningCertificate` instead of `SigningCertificateV2` (SIG-4). Until 1.9, receivers SHOULD accept both.

In 1.8, a message without a timestamp does not meet the standard, but whether a receiver must refuse it is undecided @i163. Until 1.9, a receiver SHOULD accept such a message with a visible warning and use its own time of receipt.

= Decisions and open points <decisions>

#figure(
  caption: [Decisions requested from the committee],
  sheet(
    columns: (2.6em, 1fr, 1fr),
    head[][Question][Proposal],
    [D1], [Does each vendor run its own CA, with the list of roots as the definition of "trusted issuer"?], [Yes],
    [D2], [Does DigiGO manage the trust repository and its domain? Which two people approve roots?], [Yes; DigiGO appoints them],
    [D3], [Must the timestamp service be qualified under eIDAS (issue 161), or only independent (minutes of 2023)?], [Qualified],
    [D4], [Do vendors make an agreement with timestamp services together?], [Yes, with two providers],
    [D5], [Does 1.9 require level B-LT?], [Yes],
    [D6], [Are the CRL periods of 14 days and 12 months acceptable?], [Yes],
    [D7], [Does "unchanged" in TC113 and TC117 allow appended archive timestamps?], [Yes, as in LTA-6],
    [D8], [Who performs the archive runs?], [Each archive holder, for its own copy],
    [D9], [Is DSS the reference in case of doubt?], [Yes],
    [D10], [When does the exception for existing certificates end?], [When 1.9 takes effect],
  ),
)

Open points that need no decision now:

- Evidence records for large archives.
- Signed confirmations, with the signature value of the received message.
- A change to the promoted XSD to allow `id` on the message root. Signed messages need this in 1.8 as well.
- Confirmation by a proof of concept that DSS validates signatures as described in @archive, in particular the order of CRLs and archive timestamps.

= Alternatives considered

#sheet(
  columns: (11em, 1fr),
  head[Alternative][Why not proposed],
  [eIDAS certificate on every server], [Found very complex to impossible in 2023. Such a certificate remains possible for a customer that asks for it, if the receivers support it.],
  [List of self-signed certificates], [Every renewal needs approval by every vendor, and there is no revocation data to include for B-LT.],
  [One CA run by DigiGO], [Simpler for receivers: one root and one CRL, and revocation is independent of vendors. DigiGO would have to run or outsource a CA. A good alternative if DigiGO is willing to do so.],
  [A CA on each server], [A compromised server could issue its own certificates (PKI-4).],
  [Own timestamp service], [Makes backdating possible. The committee excluded it for 1.7.],
  [OCSP instead of CRLs], [Needs a permanently available service for a handful of certificates.],
  [Sending without a timestamp during an outage], [The message cannot reach its level, and its signature loses its proof after a year.],
)

#heading(level: 1, numbering: none)[References]

#bibliography("references.yml", title: none, style: "ieee")

#pagebreak()
#counter(heading).update(0)
#set heading(numbering: "A.1", supplement: [Appendix])

= Structure of a signed message <example>

Shortened example of level B-LT, as it is exchanged. @imprint shows what an archive run adds. The published example has an extra element `message` between `parseMessage` and these two elements, which makes no difference to the signature. The prefix `x141` stands for the namespace `http://uri.etsi.org/01903/v1.4.1#`.

```xml
<parseMessage>
  <visiXML_MessageSchema id="signedData"> … </visiXML_MessageSchema>
  <ds:Signature Id="sig">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference Id="ref-message" URI="#signedData"> … </ds:Reference>
      <ds:Reference URI="#signedProperties"
                    Type="http://uri.etsi.org/01903#SignedProperties"> … </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue> … </ds:SignatureValue>
    <ds:KeyInfo> server certificate and issuing CA </ds:KeyInfo>
    <ds:Object>
      <xades:QualifyingProperties Target="#sig">
        <xades:SignedProperties Id="signedProperties">
          SigningTime, SigningCertificateV2, DataObjectFormat
        </xades:SignedProperties>
        <xades:UnsignedProperties>
          <xades:UnsignedSignatureProperties>
            <xades:SignatureTimeStamp/>            <!-- B-T:   when it was signed   -->
            <x141:TimeStampValidationData/>        <!-- B-LT:  for the timestamp    -->
            <xades:CertificateValues/>             <!-- B-LT:  root certificate     -->
            <xades:RevocationValues/>              <!-- B-LT:  CRLs of the vendor   -->
          </xades:UnsignedSignatureProperties>
        </xades:UnsignedProperties>
      </xades:QualifyingProperties>
    </ds:Object>
  </ds:Signature>
</parseMessage>
```

#pagebreak(weak: true)
= Adding an archive timestamp <imprint>

== Placement

An archive run adds elements at the end of `UnsignedSignatureProperties`, and changes nothing else. The elements that are already there keep their content and their order. The message signature does not cover this section, so it remains valid. New elements are marked.

#[
#show raw.line: it => if it.text.contains("<!-- run") { highlight(fill: rgb("#fbe9c6"), extent: 1pt, it.body) } else { it.body }

*Before the first run* (level B-LT, as received):

```xml
<xades:UnsignedSignatureProperties>
  <xades:SignatureTimeStamp> … </xades:SignatureTimeStamp>
  <x141:TimeStampValidationData> … </x141:TimeStampValidationData>
  <xades:CertificateValues> … </xades:CertificateValues>
  <xades:RevocationValues> … </xades:RevocationValues>
</xades:UnsignedSignatureProperties>
```

*After the first run* (level B-LTA):

```xml
<xades:UnsignedSignatureProperties>
  <xades:SignatureTimeStamp> … </xades:SignatureTimeStamp>
  <x141:TimeStampValidationData> … </x141:TimeStampValidationData>
  <xades:CertificateValues> … </xades:CertificateValues>
  <xades:RevocationValues> … </xades:RevocationValues>
  <x141:AnyValidationData> … </x141:AnyValidationData>  <!-- run 1 -->
  <x141:ArchiveTimeStamp> … </x141:ArchiveTimeStamp>  <!-- run 1 -->
</xades:UnsignedSignatureProperties>
```

*After the second run:*

```xml
<xades:UnsignedSignatureProperties>
  <xades:SignatureTimeStamp> … </xades:SignatureTimeStamp>
  <x141:TimeStampValidationData> … </x141:TimeStampValidationData>
  <xades:CertificateValues> … </xades:CertificateValues>
  <xades:RevocationValues> … </xades:RevocationValues>
  <x141:AnyValidationData> … </x141:AnyValidationData>
  <x141:ArchiveTimeStamp> … </x141:ArchiveTimeStamp>
  <x141:TimeStampValidationData> … </x141:TimeStampValidationData>  <!-- run 2 -->
  <x141:AnyValidationData> … </x141:AnyValidationData>  <!-- run 2 -->
  <x141:ArchiveTimeStamp> … </x141:ArchiveTimeStamp>  <!-- run 2 -->
</xades:UnsignedSignatureProperties>
```
]

`AnyValidationData` contains the newer CRLs (LTA-2 and LTA-3). `TimeStampValidationData` contains the certificates and CRLs of the timestamp directly above it (EN 319 132-1, clause 5.5.1.2). For an archive timestamp, the next run adds them.

Each archive timestamp covers every element above it. The second therefore also covers the first and its validation data.

A VISI 1.8 message (level B-T) starts with only `SignatureTimeStamp`. Its first run adds the other three elements of level B-LT, with current CRLs, and then `ArchiveTimeStamp`. `AnyValidationData` is not needed in that case.

An `ArchiveTimeStamp` contains the canonicalization method (SIG-5) and the timestamp itself:

```xml
<x141:ArchiveTimeStamp>
  <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
  <xades:EncapsulatedTimeStamp> RFC 3161 token, base64 </xades:EncapsulatedTimeStamp>
</x141:ArchiveTimeStamp>
```

== Input

The archive timestamp covers the hash of the following parts, concatenated in this order (EN 319 132-1, clause 5.5.2.3). Each part is canonicalized separately with the method named in the `ArchiveTimeStamp` element.

+ The message root, after the transforms of its reference.
+ The signed properties, after the transforms of their reference.
+ `SignedInfo`.
+ `SignatureValue`.
+ `KeyInfo`.
+ Every element in `UnsignedSignatureProperties` that precedes this archive timestamp, in order of appearance.
+ Other `ds:Object` elements, except the one that contains the qualifying properties. VISI messages have none.

Attachments are covered through their checksums in the message root.

= Vendor file <vendorfile>

```json
{
  "id": "vendor-a",
  "name": "Vendor A B.V.",
  "securityContact": { "email": "security@vendor-a.example", "phone": "+31 …" },
  "roots": [
    {
      "file": "root-1.cer",
      "sha256": "…",
      "trustedFrom": "2027-02-01T00:00:00Z",
      "trustedUntil": null,
      "reason": null
    }
  ],
  "legacyServerCertificates": []
}
```

`trustedUntil` is set when a root is withdrawn. Signatures with a timestamp before that moment remain valid, unless `reason` states that the key was compromised earlier.

= Method for testing timestamp services <measurement>

Each service received one RFC 3161 request over HTTP for the SHA-256 hash of 32 random bytes. A service is listed as available if its response was granted and its signature matched the request.

To determine whether a service is qualified, the trusted lists of 30 countries were downloaded through the central list of the European Commission @lotl. A service is listed as qualified if the public key of the signing certificate, or of its issuer, occurs there as a service for qualified timestamps (`TSA/QTST`) with the status "granted". The signatures of the lists themselves were not verified. The Portuguese list could not be downloaded, so the Portuguese government service was left out.

The free services of HARICA, Certum, GlobalSign, DFN, Apple and FreeTSA also responded, but their certificates do not occur on the lists as qualified.

Results are a snapshot of one day. Vendors MUST check the status and conditions of a service before using it.
