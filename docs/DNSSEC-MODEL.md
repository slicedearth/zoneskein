# DNSSEC validation model

## Trust anchor and questions

ZoneSkein begins with the IANA root KeyDigest records bundled into the static build. A maintenance check downloads IANA’s current XML and detached CMS signature, validates the signer through a reviewed ICANN root certificate committed with the source, and fails when the current anchor set differs. The pinned certificate has SHA-256 fingerprint `AE:E8:99:06:D7:CC:60:C5:E1:51:F3:BB:92:3A:BF:8A:1B:28:DC:85:5D:5E:21:27:CB:52:4E:AD:4A:AD:60:3D` and expires on 18 December 2029, so its replacement must be reviewed explicitly before then. Each report labels the committed check current for 45 days, review-due through 90 days, or overdue after 90 days, and separately marks the certificate review due within 180 days of expiry. Runtime validation does not fetch trust anchors or silently update them.

For a requested name, including the root, ZoneSkein asks the selected recursive resolver for the root DNSKEY RRset and then DS and DNSKEY material for each possible delegation towards the requested name. When an application type is selected, it queries that owner and type after authenticating the containing-zone keys. A CNAME, DNAME, or SVCB/HTTPS AliasMode answer can move validation to another owner, where the required delegation and application checks continue within the same bounded run. Requests use DNS wire format with `CD=1` and `DO=1`, allowing the browser to validate returned material independently of the resolver’s AD decision.

Every response must have the expected zero ID, exactly one matching IN-class question, an untruncated body, and the requested name and type. The transport checks a declared body length before reading, streams at most 65,535 octets, and rejects malformed section counts or trailing data. The validator then isolates the exact owner, class, type, and answer-section RRset with only its own covering RRSIG records. Unrelated, wrong-class, or sibling data cannot authenticate the requested RRset.

## Local validation

At the root, each bounded candidate DNSKEY is hashed and compared with an in-date bundled IANA anchor. A matching anchor key must then authenticate the complete root DNSKEY RRset.

For each secure delegation:

1. The already trusted parent DNSKEY set verifies the exact child DS RRset.
2. ZoneSkein calculates DS digests over the canonical child owner and DNSKEY RDATA.
3. A supported authenticated DS must match a returned child DNSKEY by digest, key tag, and signing algorithm.
4. The matching child key verifies the exact child DNSKEY RRset before its eligible zone keys become trusted for the next step.

DS digest types SHA-1, SHA-256, and SHA-384 are implemented for validation. Browser Web Crypto supports RSA/SHA-1 algorithms 5 and 7 for legacy RRSIG validation, RSA/SHA-256 algorithm 8, RSA/SHA-512 algorithm 10, ECDSA P-256/SHA-256 algorithm 13, ECDSA P-384/SHA-384 algorithm 14, and Ed25519 algorithm 15 when the browser exposes it. Every RSA validation path requires a modulus from 1,024 through 4,096 bits; shorter published example keys remain canonicalisation fixtures but cannot establish a verified result. The lower bound preserves compatibility with deployed legacy DNSSEC keys and is not a recommendation for new key generation. Ed448 algorithm 16 is validated through one dynamically loaded, version-locked cryptographic primitive with independent audit history because Web Crypto does not expose Ed448. That dependency receives only the already bounded signature, signed-data, and 57-octet key values; ZoneSkein owns DNS wire binding, canonicalisation, algorithm policy, key selection, work accounting, and fail-closed result classification. A separate 64-operation whole-run ceiling limits the higher-cost Ed448 path within the general cryptographic ceiling. The corrected RFC 8080 erratum vector is retained as an interoperability test. Under RFC 9905, algorithm 5 or 7 DS records cannot establish a secure delegation and an authenticated DS RRset containing only those algorithms establishes an insecure boundary. SHA-1 digest type 1 remains implemented for validation, including otherwise acceptable algorithms. Record Studio blocks new SHA-1 DS and DNSKEY output, while the zone linter diagnoses algorithms 5 and 7 on DS, DNSKEY, and RRSIG records.

Exact positive A, AAAA, CAA, CNAME, HTTPS, MX, NS, PTR, SOA, SRV, SVCB, TLSA, and TXT RRsets can then be verified with those authenticated zone keys. ZoneSkein reconstructs canonical RDATA itself: embedded domain names are expanded and lower-cased, numeric fields are encoded in network order, SRV, SVCB, and HTTPS target names reject prohibited compression pointers, and opaque address, text, CAA, TLSA, and service-parameter octets retain their wire value. The complete exact-owner, IN-class RRset is sorted with DNS set semantics before signature verification. Malformed extra signatures are ignored when another current RRSIG validates, rather than allowing injected signature debris to downgrade an otherwise authentic RRset.

This result authenticates the selected RRset, not the application behaviour it describes. For types other than a direct CNAME inspection, a CNAME or DNAME transition is authenticated with its owner-zone keys before validation continues at the substituted target. SVCB and HTTPS priority-zero AliasMode records are handled the same way; non-zero ServiceMode records remain terminal authenticated data rather than aliases. When one authenticated AliasMode RRset offers divergent priority-zero targets, the RRset remains authenticated but the overall result is Incomplete because bounded branch validation is not implemented; ZoneSkein does not choose or query one target arbitrarily. Every followed transition and the final answer must authenticate, so the weakest link controls the result.

A signature with fewer labels than the returned owner is cryptographically checked against its reconstructed wildcard owner, but it becomes secure only when authenticated NSEC or NSEC3 evidence proves the required next-closer non-existence. Negative application answers likewise require locally verified NODATA or name-error proof sets; a resolver response code or AD bit never supplies that proof.

RRSIG time fields use 32-bit DNS serial arithmetic and reject zero-length, half-range, or longer ambiguous intervals. Signatures must use the exact infrastructure owner-label count, remain inside the signer’s zone, identify an eligible zone key, and canonicalise without error. Exact duplicate RRset members use DNS set semantics. NSEC Next Domain Name RDATA retains its original wire case during signature verification, as clarified by RFC 6840. Fixed external vectors cover every claimed signing algorithm, all three DS digests, mixed-case NSEC RDATA, canonical names, and time wrap-around independently of the production signing-data helper.

Each cryptographic step records when it was checked. Before returning any authenticated terminal result, ZoneSkein also requires every supporting verified signature and the selected root trust anchor to be current at one final common instant. A chain assembled from non-overlapping validity windows remains incomplete.

## Authenticated denial

An absent DS or application RRset is not accepted from the resolver’s response code alone. ZoneSkein requires signatures from the already trusted zone and evaluates the denial data locally.

- An exact-owner NSEC proof establishes an insecure delegation only when its canonical bitmap has NS present and DS, SOA, CNAME, and DNAME absent.
- A signed NSEC interval can establish that an intermediate label is an empty non-terminal. Canonical ordering compares raw label octets with ASCII case folding and cannot cross a delegation or DNAME boundary.
- An exact-match NSEC3 proof applies the same delegation bitmap rules and validates canonical owner, flag, hash-length, iteration, salt, and bitmap structure.
- An NSEC3 Opt-Out proof requires authenticated records for the longest matching closest provable encloser and an Opt-Out interval covering its next-closer name with identical parameters.

Opt-Out does not authenticate that the covered name exists. It proves only that the name may or may not exist as an insecure delegation, so ZoneSkein stops with **Opt-Out: existence indeterminate**. It never upgrades that proof to an insecure delegation based on an unsigned response code or referral.

For application NODATA, exact-owner or wildcard NSEC/NSEC3 bitmaps must omit both the requested type and CNAME. For NXDOMAIN, the selected proof set must establish the closest encloser, deny its one-label-longer next closer, and deny the corresponding wildcard. Wildcard-positive answers use the same next-closer discipline. Compact RFC 9824 NXNAME proofs are accepted only with their required bitmap and immediate successor form. NSEC3 Opt-Out is never used to authenticate application NODATA, wildcard synthesis, or name existence.

An authenticated DNAME boundary can be followed only when an application type supplies a concrete alias position; a delegation-only run can still stop with a separate boundary result. Malformed bitmaps, reserved flags, wrong hash lengths, out-of-zone owners or signers, contradictory data, invalid signatures, alias loops, and incomplete proof sets fail closed.

## Resource and cache bounds

The application limits each run to 80 DNS questions, four concurrent requests, 64 authenticated alias transitions, and eight seconds per network request. Before cryptographic processing, the independent DNSSEC wire binder accepts at most 512 resource records and 32,768 bounded name-decoding operations in one 65,535-octet packet, with no more than 256 operations for any one compressed name. DNSSEC then applies both per-operation and shared whole-run bounds: 64 records, 16 signatures, and 32 keys for one RRset; 64 authority records and 32 denial RRsets for one denial; 500 NSEC3 iterations per record; and aggregate ceilings of 4,096 record examinations, 1,024 key examinations, 512 signatures, 512 digest operations, 512 cryptographic verification attempts including no more than 64 Ed448 attempts, and 20,000 NSEC3 hash rounds. Cancellation is checked between bounded digest and verification operations.

Authenticated cache entries expire at the earliest applicable received RR TTL, RRSIG TTL, RRSIG Original TTL, negative TTL, or signature expiry. Negative data is additionally capped at three hours, and response age is subtracted before insertion. A secure exported report also records the earliest expiry among the supporting current signatures and any dated trust anchor, using RFC 1982 serial arithmetic relative to the common validation instant. In-flight deduplication, per-resolver token buckets, a rolling cross-tab window, cooldowns, and the ordinary question budget also apply.

These browser-side controls limit normal use but are not tamper-resistant. A modified static client can bypass them, so public resolvers still enforce their own service controls.

## Conclusions

- **Locally validated** means every actual delegation and followed alias transition from a current bundled root anchor to the final requested RRset authenticated locally at the report’s common validation instant. A negative or wildcard result also includes every required authenticated denial RRset.
- **Insecure delegation** means exact, locally authenticated parent denial evidence establishes an unsigned child delegation.
- **Opt-Out: existence indeterminate** means authenticated NSEC3 evidence covers the name but cannot prove whether an insecure delegation exists.
- **Not a delegation** means authenticated evidence shows that the requested or intermediate name is not an unsigned zone cut.
- **DNAME boundary** means a delegation-only run reached authenticated DNAME evidence without a selected application type that could continue the alias path.
- **Bogus** means a supported authentication path was present but failed, was malformed, or contradicted the response.
- **Unsupported** means no available browser cryptographic path could evaluate the required algorithm.
- **Incomplete** means required evidence was absent, did not remain valid at one common instant, exceeded a work bound, was not safely modelled, or could not be retrieved.

The resolver remains the transport and can omit, delay, replay within cache and signature lifetimes, or block data. It cannot make an unrelated or unsigned RRset locally valid. A secure delegation path does not establish service safety, global consistency, correct application records, or successful certificate or email operation.

The bundle records its retrieval date separately from the latest successful comparison with the signed IANA data. `npm run check:dnssec-anchors -- --record` refreshes the dated verification receipt after the CMS, signer and complete key-set checks pass. The build rejects a receipt for different keys; an ordinary build does not advance the date.
