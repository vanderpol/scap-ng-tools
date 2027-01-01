#!/usr/bin/env python3
"""Verify proposed examples reference retained source Rules and local IDs."""
import argparse, pathlib, sys, yaml

def walk(x, out):
    if isinstance(x, dict):
        if x.get('source_rule_id'): out.add(x['source_rule_id'])
        for v in x.values(): walk(v, out)
    elif isinstance(x, list):
        for v in x: walk(v, out)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--root', type=pathlib.Path, default=pathlib.Path(__file__).parents[1])
    args = ap.parse_args(); errors=[]
    for example in sorted((args.root/'examples').glob('*.yaml')):
        data=yaml.safe_load(example.read_text()); family=data['family']
        source=yaml.safe_load((args.root/'families'/f'{family}.yaml').read_text())
        source_ids={r['source_rule_id'] for b in source['benchmarks'] for r in b['rule_membership']}
        refs=set(); walk(data, refs)
        missing=refs-source_ids
        if missing: errors.append(f'{example}: missing source refs: {sorted(missing)}')
        declared={r['id'] for r in data.get('rules', [])}
        memberships={m['rule_ref'] for b in data['benchmarks'] for m in b.get('publication',{}).get('rule_membership',[])}
        if not memberships <= declared: errors.append(f'{example}: membership refs not declared: {sorted(memberships-declared)}')
        print(f'{example.name}: source_refs={len(refs)} local_rules={len(declared)}')
    if errors:
        print('\n'.join(errors), file=sys.stderr); return 1
    return 0
if __name__ == '__main__': raise SystemExit(main())
