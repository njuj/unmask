# unmask

[![ci](https://github.com/njuj/unmask/actions/workflows/ci.yml/badge.svg)](https://github.com/njuj/unmask/actions/workflows/ci.yml)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
![python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**Follow a malware delivery chain to the RAT at its end, and find out who controls it.**

<p align="center"><img src="docs/banner.svg" width="100%" alt="unmask: how it works"/></p>

<p align="center"><img src="docs/demo.svg" width="100%" alt="unmask running in a terminal"/></p>

Most RAT infections today are not one file. A fake game cheat or "FPS booster" carries a loader;
the loader hides an encrypted payload in a resource, an overlay or a script; the payload is XWorm,
njRAT, AsyncRAT, DcRat or VenomRAT. `unmask` opens each stage, peels off whatever wraps the next one, and keeps going until it
reaches the RAT, then decrypts its configuration the way the RAT itself does at start-up.

It never runs the sample, never downloads a stage from the attacker's server, and never connects to a C2.

```
$ unmask FpsBooster_v2.1.zip

 CHAIN
 ① FpsBooster_v2.1.zip  ZIP, 2 file(s)
    └─② FpsBooster.exe  .NET exe, assembly "bait_booster"
       └─③ FpsBooster.Properties.Resources.resources  .NET resources, 2 entries
          └─④ icon_data  .NET exe  njRAT 0.7d
               from resource entry icon_data  ·  XOR (12-byte key "kira-unmask!")
    └─⑤ tools/Updater.exe  .NET exe, assembly "bait_booster"
       └─⑥ overlay (3,116 bytes after the last section)  .NET exe  XWorm 5.6
            from overlay  ·  reversed base64  →  gzip

 XWorm 5.6 configuration  ·  stage ⑥, class Stub.Settings
   confidence: confirmed  (verified cryptographically or by an exact structure that cannot occur by chance)
   evidence  [confirmed] xworm.aes-md5-mutex: 11 of 11 encrypted values decrypt with AES-256-ECB under MD5("q8R2vT6yN4kP1mXw") to valid padding and printable text
   decrypted with AES-256-ECB, key = MD5(mutex "q8R2vT6yN4kP1mXw") as XWorm derives it
   C2                               kira-lab-c2.duckdns.org:7000  Duck DNS · dynamic DNS
   Encryption key                   <123456789>
   Separator                        <Xwormmm>
   Mutex                            q8R2vT6yN4kP1mXw
   Install folder                   %AppData%
   Installed as                     XClient.exe
   USB spreader name                USB.exe
   Telegram bot token               7310452291:<redacted>
   Telegram chat ID                 5207741936

 TAKE IT DOWN  ·  report these and the attacker loses every victim at once
   kira-lab-c2[.]ddns[.]net:5552  No-IP · dynamic DNS  →  noip.com abuse report
   kira-lab-c2[.]duckdns[.]org:7000  Duck DNS · dynamic DNS  →  duckdns.org
   Telegram bot 7310452291  →  abuse@telegram.org
```

(The output above is from the repository's own test samples: lab host names and a made-up token.)

## What it opens

| Stage | How |
|---|---|
| .NET executables | its own ECMA-335 metadata reader: every table, the string heaps, the IL of static constructors (where builders write the config), manifest resources, `.resources` files (byte arrays, streams, serialized images), static byte arrays |
| Native executables | resources, the overlay after the last section, executables embedded in plain form |
| ZIP | every file; password-protected ZIPs are tried with the usual "infected", "1234"… |
| Scripts | batch, PowerShell, VBScript, JavaScript peeled layer by layer by the [unwrap](https://github.com/njuj/unwrap) engine (vendored) |
| Wrappers | Base64 (also reversed), hex, byte lists, gzip, zlib, raw deflate, reversed bytes |
| XOR | **any repeating key up to 30 bytes, recovered outright**: a Windows executable's first 60 bytes are nearly always the same DOS header, so XOR-ing them with the blob *is* the key, and the PE signature where the header points confirms it |
| AES | loaders keep the key and IV as Base64 next to the ciphertext; every key-sized and IV-sized literal is tried against every ciphertext-sized one, CBC and ECB, and a right key shows itself through valid padding and a recognisable result |

A stage that sits on a server (a Discord attachment, a raw GitHub file, a paste) is reported as a URL
with its provider and **not fetched**: downloading it can tip off the attacker, and the right move is
to have it removed.

## RAT configurations

| Family | What comes out |
|---|---|
| **njRAT** (0.7d and the 0.7NC / Lime-style editions) | C2 host and port (also when Base64-encoded), victim name / campaign, version, separator, install name and folder, registry key, BSOD-on-kill, install / Startup-folder / Run-key flags |
| **XWorm** (the AES-MD5(mutex) scheme of 3.x–5.x) | every field decrypted: C2 hosts, port, encryption key, separator, group, mutex, install folder and name, USB spreader name, keylogger file, sleep, Telegram bot token and chat ID (or "not used"), pastebin-mode C2 URL |
| **AsyncRAT**, **DcRat**, **VenomRAT** (PBKDF2 + AES-256-CBC + HMAC scheme) | every field decrypted: C2 hosts × ports, version, group, mutex, install flag, folder and name, anti-analysis and BSOD flags, pastebin-mode C2 URL, and the pinned server certificate's name (`CN=AsyncRAT Server`, `CN=DcRat Server`). The salt is tried from the known builders' salts and then from the sample's own byte arrays and strings; the HMAC confirms the right one, so a decrypted value is never a guess |

**Obfuscated builds still work.** When an obfuscator renames the `Settings` fields, the mutex is
found among the plain-text values by trying each as the key, and every decrypted value is
recognised by its shape (a host, a port, `<digits>` for the key, `<letters>` for the separator, a
`%folder%`, a `.exe`), so the result is the same as for a clean build.

## How sure is it

Every configuration carries a **confidence** level and the **evidence** behind it: a rule id, what was
seen, where, why it matters and how strong it is. The levels, strongest first:

| Level | Meaning | Where unmask uses it |
|---|---|---|
| `confirmed` | verified cryptographically | XWorm: several values decrypt under the mutex-derived key to valid padding and text. AsyncRAT / DcRat / VenomRAT: a 256-bit HMAC passes. The builder's own DcRat / VenomRAT salt names the fork |
| `high` | several specific, independent indicators agree | njRAT with the builder's own field names, a separator and a C2; a fork named by its decrypted certificate or version |
| `suspicious` | fits the family, could be copied or coincidental | njRAT whose field names were renamed (a separator, a version, a host and a port together); an AsyncRAT-shaped `Settings` class whose values no key opens (a TLS client with SHA-512 hashes in Base64 has the same shape) |
| `weak` | a generic keyword or API reference | every script / API "behaviour" (`Invoke-Expression`, `VirtualAlloc`, `Assembly.Load`…): legitimate software has them too |
| `informational` | context, not an indicator | version strings, renamed-field notes |

The overall **assessment** (`malicious`, `suspicious`, `inconclusive`, `no RAT configuration found`) rests
only on configurations: `malicious` needs a `confirmed` or `high` one. Keywords never make a file
malicious, and no configuration never makes it safe. Field *values* are what the sample stores; when the
builder's field names were obfuscated, the *labels* are assigned by shape and are a best guess.

MITRE ATT&CK techniques are listed in two kinds, kept apart: **from the configuration** (only an njRAT
builder flag that is switched on: Run key / Startup folder → T1547.001, USB spreading → T1091, scheduled
task → T1053.005) and **weak** keyword matches in scripts, which are shown as such.

## Taking it down

For every C2, `unmask` says who runs the infrastructure and where to report it: dynamic DNS
(Duck DNS, No-IP, Dynu, FreeDNS, dynv6), tunnels (ngrok, playit.gg, portmap.io, Cloudflare Tunnel…),
file and paste hosts (Discord, GitHub, Pastebin, catbox…). Reporting a dynamic-DNS name or a tunnel
cuts the attacker off from every victim at once. `--lookup` asks the public RDAP registries for the
abuse contact of an IP's network or a domain's registrar (the registry, never the C2).

The Telegram bot is reported by its ID. **Do not use an attacker's token yourself**: it is
someone else's account, and taking it over is unauthorised access even when the owner is a criminal.
The same goes for connecting to a C2. Report, block, share.

## Use

```
unmask sample.exe                          # the chain and every configuration
unmask suspicious/                         # every file in a folder
unmask sample.exe --json                   # machine-readable
unmask sample.exe --iocs iocs.txt          # C2s, next-stage URLs and stage hashes, one per line
unmask sample.exe --yara rules.yar         # a YARA rule per configuration, from the strings as stored
unmask sample.exe --stix bundle.json      # STIX 2.1: malware, indicators, relationships
unmask sample.exe --dump stages/           # save every extracted stage for further analysis
unmask sample.exe --lookup                 # abuse contacts from RDAP
unmask sample.exe --timeout 60             # stop opening new stages after 60 s (default 300)
unmask sample.exe --show-secrets           # print Telegram bot tokens in full (redacted by default)
```

Exit codes: `0` no RAT configuration found, `1` configuration found, `2` could not run (a bad option, no files
to analyse, or an unexpected error: its traceback, escaped, on stderr), or a file could not be read and no
configuration was found in the others. One unreadable or broken file no longer stops the
rest of a batch.

### Output formats

* **JSON** (`--json`, `schema_version: 2`): every schema 1 field is unchanged; new keys are only added.
  `case` (a unique id, UTC time, tool version, the input's SHA-256 and size, the limits used and any that
  were hit), `assessment` (verdict, confidence, basis, limitations), `parent_sha256` on every stage, and per
  configuration `confidence`, `evidence` and `techniques`; every script behaviour has `"strength": "weak"`.
* **IOC list** (`--iocs`): C2 endpoints and hosts, next-stage URLs, mutexes, Telegram bot IDs and the
  SHA-256 of every stage.
* **YARA** (`--yara`): one rule per configuration from the values as stored (UTF-16), escaped so a value
  cannot break the rule.
* **STIX 2.1** (`--stix`): a subset, not the whole standard: `malware`, `indicator` (domain, IPv4/IPv6, URL
  and file SHA-256 patterns) and `indicates` relationships. Private, loopback and documentation addresses,
  and reserved names (`example.com`, `.test`, `.local`, `.invalid`, `.localhost`, `home.arpa`), are left
  out: shared as indicators they would make others block their own networks. Ids are UUIDv5 of
  the content, so the same sample gives the same ids (STIX recommends v4 for these objects; v5 is a
  deliberate choice for deduplication). unmask's confidence word is kept as `x_unmask_confidence`, not
  turned into a number. The bundle is checked against the specification by the tests, not by the
  official `stix2-validator`.

Telegram bot tokens are credentials for someone else's account: every output shows the bot ID (what
Telegram's abuse desk needs) and `<redacted>` for the secret, unless `--show-secrets` is given.

## Safety and limits

* **Static only.** Nothing from a sample is ever run, imported or loaded. Next stages on a server are
  reported, never fetched. No connection is made to any host a sample names.
* **Network:** only `--lookup`, and only to the public RDAP service (`rdap.org` and the registry it
  redirects to), for public addresses and names; private and documentation addresses are not looked up.
* **Archives are never extracted to disk.** ZIP members are read into memory; a name like
  `../../x` or `C:\x` is only a label. `--dump` names files from their hash, never from the sample.
  In a folder given on the command line, links are skipped and only regular files are read.
* **Bounded work** for every sample:

  | Limit | Value |
  |---|---|
  | input file | 200 MB |
  | one decoded or decompressed blob | 64 MB (a bigger gzip / zlib / deflate stream is treated as a bomb and dropped) |
  | everything held for one sample | 1 GB |
  | stages / depth | 200 / 16 |
  | blobs examined per search | 256 |
  | ZIP members opened | 200 |
  | time | `--timeout`, 300 s; checked between stages and between key trials (one PBKDF2 run or decode step is not interrupted) |

  A limit that is hit is noted on the stage, printed as `limit … the analysis above is incomplete`, and
  listed in the JSON `case.limits_hit`. Resource tables (PE, .NET manifest resources, static arrays,
  `.resources` entries) never yield more bytes than the file holds, whatever their counts say: an entry
  named twice is read once, and an entry past that bound is skipped (not the ones after it) and noted
  on the stage as a forged table, which also marks the analysis incomplete. An executable embedded in
  another reaches the next embedded header or the end of its own sections, whichever is further, so
  eight of them cannot copy the carrier eight times.
  There is no compression-*ratio* limit on purpose: malware is often padded with hundreds of MB of zeros,
  so the absolute size limit is what keeps memory bounded.
* **Known limits of the limits.** One PBKDF2 run or decode step is not interrupted, so a run ends after the
  step in progress (about 0.1 s each on a desktop CPU). Memory used while searching one blob (at most 256 candidates of up to 64 MB)
  is bounded by those caps but not counted in the 1 GB total.
* **Terminal safety.** Names and values from a sample are printed with control characters and bidi
  overrides escaped (`\x1b`, `\u202e`), so a sample cannot move the cursor, hide a line, rename the
  terminal or reverse a file name; the same applies to every line of the IOC list. Escaping goes by Unicode
  category: every control, format (bidi, zero-width, tag characters), line or paragraph separator, lone
  surrogate and code point unassigned in the running Python's Unicode; private-use characters are not escaped.

## Taking it down

```
pip install git+https://github.com/njuj/unmask
```

or just `python -m unmask` from a clone. Python 3.10+, no dependencies.

## Handle samples safely

Analyse real samples in a virtual machine or a dedicated analysis box. Your antivirus will (rightly)
quarantine them as soon as they touch disk. `unmask` only reads bytes, but the files it reads are
live malware.

## Code map

| Module | Does |
|---|---|
| `cli.py` | arguments, choosing and reading input files, writing the outputs |
| `trace.py` | the chain: opens each stage (PE, ZIP, `.resources`, script), hands its blobs to `layers`, enforces the limits |
| `layers.py` | finds the next stage inside a blob: Base64, hex, byte lists, gzip / zlib / deflate, XOR, AES key hunt |
| `pe.py`, `dotnet.py` | bounds-checked PE and ECMA-335 readers (tables, heaps, static constructors, resources) |
| `families.py` | the njRAT, XWorm and AsyncRAT-family extractors, their evidence and confidence |
| `report.py` | text report, assessment, JSON, IOC list, YARA; escaping and redaction of sample text |
| `stix.py` | the STIX 2.1 bundle |
| `providers.py` | who runs a host and where to report it; the RDAP abuse lookup |
| `aes.py` | AES in pure Python (decrypt only what the sample's own scheme needs) |
| `scripts/` | the vendored [unwrap](https://github.com/njuj/unwrap) script deobfuscator |

## Tests

Samples are built with the real C# compiler and .NET's own `ResourceWriter`: inert classes holding a
configuration in exactly the layout njRAT, XWorm and AsyncRAT builders write (field names, encodings,
the AES-MD5(mutex) and PBKDF2 + HMAC schemes), including XWorm and DcRat builds with every field renamed, and a "booster"
bait carrying njRAT XOR'd in its resources. The binaries are committed with their source; on Windows CI
they are rebuilt from source and checked again. No live malware is in this repository or was used to
build it, so new builder versions that change the layout need a sample to confirm; issues welcome.

The tests cover AES against the FIPS-197 vectors, XOR key recovery up to 30 bytes, every wrapper, AES key
search, whole chains (bait → resources → XOR → njRAT, overlay → reversed Base64 → gzip → XWorm, ZIPs of
chains, Base64 text holding a ZIP, AES-sealed payloads), the command line, YARA rules checked against the
bytes they describe, and **600 randomly damaged samples**, which caught a forged metadata row count that
would have hung the parser (a trick malware uses against analysis tools).

`tests/test_hardening.py` covers hostile input and the 0.3.0 additions with synthetic fixtures only:
gzip / zlib bombs, truncated and forged `.resources` files, PE and .NET resource tables that point many
entries at one blob, ZIPs nested 30 deep, path-traversal member names with `--dump`, links and FIFOs in the
input, the time and memory limits, terminal escapes and newlines in names, YARA escaping, token redaction,
benign classes and text full of scary words (which must not give a family), the confidence and evidence of
every sample, the JSON schema 1 fields, the STIX bundle, and malformed RDAP answers (no network). Forged
`.resources` entries, manifest resources and static arrays (duplicate, invalid, overlapping and oversized),
embedded executables, a benign AsyncRAT-shaped settings class and the deadline during key search are
covered too; the forged .NET tables are hand-built metadata, not compiled assemblies or real samples.

Loader-shaped script fixtures are deliberately not kept here: antivirus engines quarantine them, and a
test suite should not ship a working loader. Script peeling is covered by unwrap's own tests.

```
python -m unittest discover -s tests -t . -v
```

## License

MIT
