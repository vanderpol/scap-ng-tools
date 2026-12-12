# Historical Python normalizer/compiler parity test matrix

The historical Python suites at the pinned research commit contained 24
regression tests: 17 repository-normalizer tests and 7 compiler tests. All
24 pass unchanged against the pinned Python implementation. Go now has
independent tests covering the applicable behavior rather than copying Python
implementation details.

| Historical capability | Go evidence | Status |
|---|---|---|
| Exact semantic Assessment fingerprinting | `TestPythonParityExactMergeNearDuplicateAndRuleAdvisory` | passed |
| Cross-Benchmark exact reuse and stable shared identity | same test; authoring tests | passed |
| Manual Assessment naming/mode retention | `TestPythonParityManualSharedFilenameAndMode` | passed |
| Applicability Assessment reuse and closure | `TestPythonParityApplicabilityAssessmentRewriteAndClosure` | passed |
| Missing applicability reference fails closed | `TestPythonParityMissingApplicabilityReferenceFailsClosed` | passed |
| Rule overlap advisory queue | `TestPythonParityExactMergeNearDuplicateAndRuleAdvisory` | passed |
| Platform-neutral naming and OS/subject classification | grouped-layout and classification tests | passed |
| Persistent cache and invalidation | cache persistence/invalidation tests | passed |
| Dry-run nonmutation | `TestPythonParityDryRunDoesNotMutateAuthoringRepository` | passed |
| Transactional failure boundary | `TestPythonParityFailedAuthoringValidationDoesNotMutateStaging` | passed |
| Published-repository idempotence | `TestPythonParityAuthoringRewriteIsIdempotentAfterSharedPublication`; full published replay receipt | passed |
| Shared Assessment discovery on repeat invocation | `TestSharedAssessmentPathIsRecognizedOnlyForAuthoringDiscovery` | passed |
| Rule source paths to logical IDs | compiler path-resolution test | passed |
| Assessment source paths to logical IDs | compiler path-resolution test | passed |
| Applicability catalog and condition closure | compiler applicability test | passed |
| Relocation without identity change | compiler relocation test | passed |
| Wrong catalog and missing Rule fail closed | compiler rejection test | passed |
| Deterministic ZIP member ordering | `TestWriteZipIsDeterministicAndRejectsNoImplicitMembers` | passed |
| Manifest safety/digest checks | `TestValidateManifestShapeRejectsUnsafeAndMalformedObjects` | passed |

The Go implementation deliberately does not reproduce historical invalid
`ng.shared.*` IDs, implicit identifier evidence, or signing behavior inside
the normalizer. These are documented semantic differences, not parity gaps.
Exact full-corpus counts remain matched at 1,122 duplicate groups, 2,944
instances avoided, and 18.72% reduction. RI runtime equivalence and release
qualification remain separate gates.
