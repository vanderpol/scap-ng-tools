# Oracle Linux regression and full-corpus refresh

All matched runs used source SHA
`31ae6bb6d37920e2fac7451ff116719f87072132c1499a4af5c4def9c6b02d96`, the
canonical 0.4.1 profile, and the same conversion options.

| Run | Converted/held Rules |
|---|---:|
| Regression checkpoint | 50 / 328 |
| Repaired Oracle run | 378 / 0 |

The 328 regression holds were not 328 independent semantic failures. Each had
two XCCDF OVAL references naming the same Definition: the default selector and
`automated`. The converter incorrectly treated these as compound checks. The
repair deduplicates only identical Definition IDs and retains distinct IDs as
explicit holds. The JSON artifact contains every affected Rule ID.

The refreshed 66-package run produced 9,293 source Rules, 24,441 native
Documents, and 712 held Rules. Compared with the matched historical run, 460
Rules recovered and none newly held. This remains unqualified conversion
evidence; RI execution and authoritative content release are separate gates.
