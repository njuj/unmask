# Changelog

## 0.3.0

### Security
- Decompression bombs: gzip and zlib blobs were inflated without a bound (a 400 MB bomb used 830 MB);
  every inflate now stops at 64 MB and a bigger stream is dropped.
- Forged `.resources` files: entries sharing one offset were copied once each (2,000 entries over a 2 MB
  payload used 8 GB); a truncated header raised `struct.error` and crashed the whole analysis. Entries are
  now cut at the next entry and read once, and a truncated file is a noted error. The same "never more
  bytes than the file holds" bound applies to PE resources, .NET manifest resources and static arrays;
  a skipped entry marks the analysis incomplete, and a damaged entry no longer hides the ones after it.
- Embedded executables were each sliced to the end of the carrier (8 headers in a 60 MB file held 2.9 GB);
  each is now cut to the end of its own sections.
- Memory across a batch: each file's stages are released before the next file is read, and a file is
  read with a buffer of its own size rather than the 200 MB limit.
- Terminal injection: a ZIP member name could carry escape sequences (rename the terminal, hide a line
  with `ESC[8m`, reverse a name with U+202E) into the report, and a newline in a name added a line to the
  `--iocs` list. Sample text is now escaped in the report and the IOC list.
- YARA: a value with a quote or newline (including the version in `meta`) could break or rewrite the
  rule. Values are escaped; non-ASCII values, which `wide` could never match, are left out.
- One failing stage or file no longer ends the run: the error is noted and the others are analysed.
  Devices and FIFOs are not read, links inside a folder are skipped.
- RDAP answers are read with a size bound and parsed defensively; no lookup for private or
  documentation addresses.
- Per-sample limits: 1 GB held across stages, 256 blobs per search, a `--timeout` (300 s, also checked
  between key trials: forged AsyncRAT-shaped classes cost about one second of PBKDF2 each), 200 ZIP
  members. Hitting one is reported as an incomplete analysis.

### Detection
- njRAT false positive: a class holding any punctuation run and a version-like string (`"://"` and `"1.0"`)
  was reported as njRAT. Renamed builds now need a separator, a version, a host and a port together.
- An AsyncRAT-shaped settings class that no key opens is `suspicious`, not `high`: field names and
  Base64 values of the right length also describe a TLS client holding SHA-512 hashes.
- A dotted quad must be a valid IPv4 address to count as a C2 (`999.1.1.1` is not).
- Every configuration has a `confidence` (confirmed, high, suspicious, weak, informational) and
  `evidence` records (rule, finding, location, reason, strength); the report ends with an assessment
  that keeps verdict, basis and limitations apart.
- ATT&CK techniques from njRAT builder flags that are switched on; script keyword matches are labelled weak.

### Output
- JSON `schema_version: 2`, additive only: `case`, `assessment`, `parent_sha256`, per-config confidence,
  evidence and techniques, per-behaviour strength.
- `--stix FILE`: a STIX 2.1 subset (malware, indicators, relationships); private and documentation
  addresses and reserved names (`example.com`, `.test`, `.local`…) are not exported as indicators.
- Telegram bot tokens are redacted everywhere, also inside `api.telegram.org/bot<token>` URLs, unless
  `--show-secrets` is given; the IOC list gains mutexes and Telegram bot IDs.
- Exit code: a batch with an unreadable file still reports the others, and returns 1 if any configuration
  was found, otherwise 2.
