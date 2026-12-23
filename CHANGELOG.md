# Changelog

## Unreleased

### Changed
- **Breaking for scripts that read the exit code:** an unexpected error ended with Python's exit code 1, which reads
  as "configuration found". It now exits `2`, the error code, with the traceback (escaped) on stderr.

### Security
- Names and values from a sample is escaped for the terminal by Unicode category, not by a list of ranges: every
  control (Cc), format (Cf: bidi marks, zero-width and tag characters, U+00AD, U+061C), line or paragraph separator
  (Zl, Zp), lone surrogate (Cs) and code point unassigned in the running Python's Unicode (Cn) is shown as `\xNN`,
  `\uNNNN` or `\UNNNNNNNN`. Before, among others, tag characters, U+00AD, U+061C, lone surrogates and unassigned
  code points reached the terminal raw. Private-use characters stay as they are; JSON output is unchanged.
- Every stderr line that names a sample (a link skipped, not a regular file, over the size limit, a read error, a
  stage's trace error) printed its path raw; the path is the attacker's choice. It is escaped now.
- Colour codes inside a sample's text (the same `ESC[...m` sequences unmask uses) reached the terminal, with or
  without `--no-color`, so a sample could colour its own text. Only unmask's own colour codes pass now; without
  colour no escape sequence is written.
- An unexpected error (a bug) printed Python's traceback raw, and a traceback can quote the input. Every line of it
  is now escaped the same way.
- A usage error repeated the offending argument raw (`unrecognized arguments: ...`), and a file name can start with
  `-`. The message is now escaped; argparse's wording and exit code 2 are unchanged.

### Tests
- `test_many_mz_bytes_are_cheap` (20 s) measures this process's CPU time (`time.process_time`) instead of
  wall-clock time, with the same limit: on a loaded machine it failed although the scan was as fast as ever. The
  slow code it guards, put back, still fails it.

## 0.3.2

### Output
- Text output: the heavy X in front of a recognised family (chain tree, configuration title, final line) is
  gone; the family name, still in red, carries it. JSON output is unchanged.

## 0.3.1

### Security
- The vendored unwrap engine is now unwrap 0.3.0. A regex with a huge repetition count inside a script
  (`-replace 'a{99999999999}'`, `.replace(/a{99999999999}/)`) raised `OverflowError`, and the whole
  sample was reported as "could not be opened"; the replace is now left undecoded and the analysis
  goes on. A large but valid count (`a{100000}b` over 200 KB) took 51 s; such a replace is no longer
  run, and the sample takes 1.4 s. unwrap's other 0.3.0 script fixes come with it: folds that grew
  without bound, numbers over 4,300 digits that crashed the run, and regexes that were quadratic on
  crafted input.
- Script peeling now gets the time left of the sample's `--timeout`; before, it was not bounded by it.
  When peeling stops at a limit, the stage says so ("script peeling stopped early: ...").

### Known limitations
- The timeout is checked between unwrap's rewrite rules and decoders: one rule's pass over one layer
  is not interrupted.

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
  each now reaches the next embedded header or the end of its own sections, whichever is further, so
  together they never exceed the carrier. Finding them copied the rest of the file for every "MZ"
  (a 60 MB file took 117 s); the header is now checked in place (0.7 s).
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
  between key trials: a forged AsyncRAT-shaped class cost about one second of PBKDF2 trials), 200 ZIP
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

### Known limitations
- One PBKDF2 run (50,000 rounds) or one decode step is not interrupted: `--timeout` is checked between
  them, so the run ends after the step in progress (one PBKDF2 run or a 64 MB inflate took about
  0.1 s on a desktop CPU).
- Memory used while searching one blob for the next layer (at most 256 candidates of up to 64 MB) is
  bounded by those caps but not counted in the 1 GB per-sample total.
- The STIX bundle was checked against the 2.1 specification by tests, not by the official
  `stix2-validator` (a third-party package; unmask has no dependencies).
- Forged .NET tables in the tests are synthetic (hand-built metadata), not compiled assemblies or
  real samples.

### Output
- JSON `schema_version: 2`, additive only: `case`, `assessment`, `parent_sha256`, per-config confidence,
  evidence and techniques, per-behaviour strength.
- `--stix FILE`: a STIX 2.1 subset (malware, indicators, relationships); private and documentation
  addresses and reserved names (`example.com`, `.test`, `.local`…) are not exported as indicators.
- Telegram bot tokens are redacted everywhere, also inside `api.telegram.org/bot<token>` URLs, unless
  `--show-secrets` is given; the IOC list gains mutexes and Telegram bot IDs.
- Exit code: a batch with an unreadable file still reports the others, and returns 1 if any configuration
  was found, otherwise 2.
