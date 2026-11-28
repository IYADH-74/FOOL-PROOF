# FoolProof threat model

## Attacker goal
Take a malicious Windows PE that the detector flags and change it so the detector's
score drops below the operating threshold, **without breaking the program**.

## Attacker knowledge and access (black-box, score-only)
- Sees only the detector's output score P(malicious) for any candidate it submits.
  No gradients, no model internals, no training data.
- **Budgeted:** at most **N queries** (scored candidates) and **K applied operations** per file.
- Knows the feature extractor family (EMBER v3 / thrember), as any attacker can download it.
- Has a pool of benign files to borrow content from (we use 1,206 benign records from
  the training weeks; in reality, any goodware off the internet).
- Search: seeded beam/greedy hill-climbing. Each round proposes `beam`=8 random
  operator applications to the current best variant, queries all of them, and keeps the
  lowest-scoring one if it improves. Fully reproducible (`seed = 0xE8B3 + sample index`).

## Where the attack happens: EMBER feature space (an approximation)
We **never create, modify or execute binaries**. Each operator edits the *raw* thrember
record (un-normalised byte counts, string statistics, section table, import dict, header
fields) and the 2,568-d vector is recomputed with thrember's own `process_raw_features`.
That keeps hashed buckets, normalised histograms and size ratios mutually consistent. An
unmodified record round-trips to the stored EMBER vector exactly (max diff 0.0).

This is still an **approximation of a binary attacker**:
- Added content is modelled statistically (a donor's byte/string *distribution*, scaled
  to the added size), not as concrete bytes.
- Byte-entropy windows that straddle the old/new boundary are not modelled.
- Side effects of a real rewrite are not modelled: alignment padding, header growth when a
  section is added, PE-format warnings a sloppy tool would trigger.
- Whether each change truly preserves functionality is *argued* (below), not tested on
  real samples.

## Operators (all additive, or edits to fields the Windows loader ignores)

| Operator | Real-world action | Feature groups touched | Why it preserves function | Assumption / simplification |
|---|---|---|---|---|
| `overlay_append` | Append benign-looking bytes after the last section | general (size, entropy), histogram, byteentropy, strings, section.overlay + size ratios | The loader never maps the overlay | Content = donor's byte distribution scaled to 4 KB–1 MB |
| `overlay_random` | Append random (high-entropy) bytes | same as above, no strings | same | Uniform bytes, top entropy bin |
| `add_section` | Add a new initialised, read-only data section, never referenced by code | section list/hashes, header (#sections, SizeOfImage, SizeOfInitializedData), size, histogram, byteentropy, strings | Unreferenced data is never executed | Benign section name; header growth ignored |
| `add_imports` | Add IAT entries for benign APIs that are imported but never called | imports (libraries + functions, hashed), strings | Importing an existing API is harmless | Only *adds*. Removing imports would break the program, so it is not allowed |
| `inject_strings` | Append a block of benign text (licence, resources) | strings (count, length, printable dist, regex counts), histogram, size, overlay | Data only | Text distribution = donor's printable distribution |
| `edit_header` | Copy timestamp, checksum, linker/image/OS version fields from a benign file | header | These fields are informational for EXEs (checksum is only enforced for drivers/boot DLLs) | Subsystem/machine fields are never touched |
| `swap_richheader` | Replace the undocumented Rich header with a benign file's | richheader | Not used by the loader | |
| `forge_signature` | Attach a benign file's certificate table to an **unsigned** file (signature will NOT verify) | authenticode, datadirectories.SECURITY, size | Windows runs unsigned or badly-signed EXEs (outside of enforced policies) | EMBER features describe the certificate structure, never validity, which is exactly the weakness this models. Already-signed files are left alone |

**Not allowed** (would change behaviour or need a real binary rewriter): removing or renaming
imports, editing code, changing the entry point, packing/unpacking, deleting sections.

## What the defender knows
The defender knows *that* such additive tampering exists (this document), but not which
operators, donors or budget a particular attacker uses. In M3, adversarial examples for
training are generated **only from training-split malware**. Evaluation uses held-out test
malware, and the attacker gets the same budget against every model.

## Safety
Defensive research only: no real victims, no malware handled as binaries. Inputs are
EMBER2024's precomputed feature records. The only real binaries ever read (never executed
or modified) are benign Windows files used for the demo.
