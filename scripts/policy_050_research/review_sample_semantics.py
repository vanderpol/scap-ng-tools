#!/usr/bin/env python3
"""Conservative AI-assisted semantic triage for the 470-pair review fixture.

This emits provisional labels and rationale. It intentionally keeps uncertain
pairs pending; it is not a gold-label generator.
"""
from __future__ import annotations
import argparse, collections, re
from pathlib import Path
from typing import Any
import yaml

STOP = {"the","a","an","must","be","is","are","to","from","for","of","on","in","with","and","or","that","this","system","operating","target","configured","configure","ensure","ensuring","shall","should","all","any","only","use","using","used","prevent","so","when","new","by","requiring","contain","at","least","one","established","changed","prevented","required","provide","capability","information","access","authorized","unauthorized","organization","organizationally","defined"}
OS_WORDS = {"windows","server","ubuntu","rhel","red","hat","enterprise","linux","oracle","ol","toss","macos","apple","solaris","version","lts","operating","system"}
CONTRADICTIONS = [
    ({"successes"},{"failures"}), ({"success"},{"failure"}),
    ({"creation"},{"modification"}), ({"create"},{"modify"}),
    ({"client"},{"server"}), ({"server"},{"client"}),
    ({"enable"},{"disable"}), ({"enabled"},{"disabled"}),
    ({"allow"},{"deny"}), ({"allowed"},{"denied"}),
    ({"include"},{"exclude"}), ({"included"},{"excluded"}),
    ({"trusted"},{"untrusted"}), ({"local"},{"remote"}),
    ({"standalone"},{"browser"}), ({"browser"},{"standalone"}),
    ({"nodev"},{"noexec"}), ({"noexec"},{"nodev"}),
    ({"read"},{"write"}), ({"write"},{"read"}),
]

def strip_platform_versions(text: str) -> str:
    text = re.sub(r"\bwindows\s+server\s+\d+(?:\.\d+)?(?:\s*/\s*\d+)?\b", " server ", text)
    text = re.sub(r"\b(?:red\s+hat\s+enterprise\s+linux|rhel|ubuntu|oracle\s+linux|ol|toss|macos|solaris|windows)\s*(?:lts\s*)?(?:\d+(?:\.\d+)?(?:\s*/\s*\d+)?)?\b", " ", text)
    return text

def normalize(text: str) -> list[str]:
    text = strip_platform_versions(text.lower().replace("/", " ").replace("-", " "))
    text = re.sub(r"\b(?:20\d\d|v\d+r\d+)\b", " ", text)
    text = re.sub(r"\b(?:upper)\s+case\b", " uppercase ", text)
    text = re.sub(r"\b(?:lower)\s+case\b", " lowercase ", text)
    words = re.findall(r"[a-z][a-z0-9]*", text)
    return [w for w in words if w not in STOP and w not in OS_WORDS]

def comparison_numbers(text: str) -> set[str]:
    text = strip_platform_versions(text.lower())
    return set(re.findall(r"\b\d+(?:\.\d+)?\b", text))

def critical(tokens: list[str]) -> set[str]:
    return {t for t in tokens if t in {"success","successes","failure","failures","creation","modification","create","modify","client","server","enable","enabled","disable","disabled","allow","deny","allowed","denied","include","exclude","included","excluded","trusted","untrusted","local","remote","standalone","browser","nodev","noexec","read","write"} or t.startswith("/")}

def compare(left: str, right: str) -> tuple[str, str, float]:
    lt, rt = normalize(left), normalize(right)
    ls, rs = set(lt), set(rt)
    for a,b in CONTRADICTIONS:
        left_a = bool(ls & a) and not bool(ls & b)
        left_b = bool(ls & b) and not bool(ls & a)
        right_a = bool(rs & a) and not bool(rs & b)
        right_b = bool(rs & b) and not bool(rs & a)
        if (left_a and right_b) or (left_b and right_a):
            return "reject", f"material polarity/role contradiction: {sorted((ls & (a|b)) | (rs & (a|b)))}", 0.0
    # Different concrete values are parameterization candidates, not direct merges.
    lnums = comparison_numbers(left)
    rnums = comparison_numbers(right)
    if lnums != rnums and lnums and rnums:
        return "parameterized_candidate", f"different literal values {sorted(lnums)} vs {sorted(rnums)}", 0.0
    if not ls and not rs:
        return "review", "no semantic tokens after normalization", 0.0
    overlap = len(ls & rs) / max(1, len(ls | rs))
    c_left, c_right = critical(lt), critical(rt)
    if left.strip().lower() == right.strip().lower() or (overlap >= .90 and c_left == c_right):
        return "same_concept_different_assessment", "same normalized subject/action/object; implementation may differ", overlap
    if overlap >= .80 and c_left == c_right:
        return "same_concept_different_assessment", "high semantic token overlap with no critical contradiction", overlap
    if overlap < .20:
        return "reject", "insufficient shared semantic content", overlap
    return "review", "shared topic but material equivalence remains unresolved", overlap

def main() -> int:
    p=argparse.ArgumentParser(); p.add_argument("input",type=Path); p.add_argument("output",type=Path); a=p.parse_args()
    rows=yaml.safe_load(a.input.read_text())['review']['rows']; out=[]; stats=collections.Counter()
    for row in rows:
        typ=row['candidate_type']; l=row['left']['source_title']; r=row['right']['source_title']
        if typ=='exact-assessment-seed':
            label='assessment_reuse_accept'; reason='exact normalized Assessment body; source Rule metadata does not veto implementation reuse'; score=1.0
        elif typ=='independent_nist_same_rule_id':
            label='concept_accept_implementation_review'; reason='independent NIST concept identity; platform Assessment remains separate'; score=1.0
        else:
            label,reason,score=compare(l,r)
        stats[label]+=1
        out.append({
            'review_id': row['review_id'], 'candidate_type': typ,
            'provisional_label': label, 'confidence': round(score,4),
            'rationale': reason, 'left': {'source_stig':l and row['left'].get('source_stig'),'source_rule':row['left'].get('source_rule'),'title':l},
            'right': {'source_stig':row['right'].get('source_stig'),'source_rule':row['right'].get('source_rule'),'title':r},
        })
    doc={'format':'scap-ng-0.5-policy-research/ai-assisted-review/1','status':'provisional-not-gold','source_candidate_count':len(rows),'labels':dict(stats),'instructions':'Provisional AI triage only. Human/DISA adjudication is required before admission.','rows':out}
    a.output.write_text(yaml.safe_dump({'review':doc},sort_keys=False,allow_unicode=True))
    print(dict(stats)); return 0
if __name__=='__main__': raise SystemExit(main())
