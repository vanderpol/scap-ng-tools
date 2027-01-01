#!/usr/bin/env python3
"""Measure descriptive 0.5.0 design metrics from the reviewed Go ledger.

This intentionally does not classify semantic equivalence. It only counts source,
conversion, provenance repetition, and historical fallback labels already present
in the reviewed ledger.
"""
import argparse, collections, hashlib, json, pathlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--ledger', type=pathlib.Path, required=True)
    ap.add_argument('--converter-commit', default='f6e67229004f020ed415d09fa04b683f5915b2c3')
    ap.add_argument('--out', type=pathlib.Path, required=True)
    args = ap.parse_args()
    raw = args.ledger.read_bytes()
    rows = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
    def values(key): return [r[key] for r in rows if r.get(key)]
    def unique_count(key): return len(set(values(key)))
    def count_items(key): return sum(len(r.get(key) or []) for r in rows)
    fallback = collections.Counter(r.get('fallback_reclassification') or 'not_historical_fallback' for r in rows)
    out = {
        'format': 'scap-ng.policy-design-metrics/0.5.0-research',
        'status': 'descriptive_not_normative',
        'converter_commit': args.converter_commit,
        'ledger_sha256': hashlib.sha256(raw).hexdigest(),
        'source_rules': len(rows),
        'source_benchmarks': unique_count('source_benchmark_id'),
        'generated_rule_assessment_pairs': sum(bool(r.get('generated_rule_present') and r.get('generated_assessment_present')) for r in rows),
        'explicit_holds': sum(r.get('go_conversion_status') == 'held' for r in rows),
        'source_rule_ids': {'occurrences': len(values('source_rule_id')), 'unique': unique_count('source_rule_id')},
        'generated_rule_ids': {'occurrences': len(values('generated_rule_id')), 'unique': unique_count('generated_rule_id'), 'collision_excess': len(values('generated_rule_id')) - unique_count('generated_rule_id')},
        'generated_assessment_ids': {'occurrences': len(values('generated_assessment_id')), 'unique': unique_count('generated_assessment_id')},
        'source_references': {k: count_items(k) for k in ('source_check_ids','source_definition_ids','source_test_ids')},
        'oval_rules': sum(bool(r.get('oval_test_types')) for r in rows),
        'oval_test_type_entries': count_items('oval_test_types'),
        'repeated_publication_provenance': {
            'fields': ['source_archive','source_benchmark_id','source_archive_sha256'],
            'occurrences_per_field': len(rows),
            'distinct_per_field': {k: unique_count(k) for k in ('source_archive','source_benchmark_id','source_archive_sha256')},
            'redundant_scalar_occurrences': sum(len(rows) - unique_count(k) for k in ('source_archive','source_benchmark_id','source_archive_sha256')),
            'interpretation': 'Candidate structural reduction only; trace remains required.'
        },
        'historical_fallback_reclassification': dict(fallback),
        'interpretation': 'Counts are evidence and screening metrics, not semantic equivalence, compliance, or labor savings.'
    }
    args.out.write_text(json.dumps(out, indent=2) + '\n')
    print(json.dumps(out, indent=2))

if __name__ == '__main__': main()
