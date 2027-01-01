#!/usr/bin/env python3
"""Fail-closed checks for source-complete family normalization research."""
from __future__ import annotations
import argparse, hashlib, json, re
from collections import defaultdict
from pathlib import Path
import yaml

PATTERNS = {
    "sql-server": ["SQL_Server_2016_Database", "SQL_Server_2016_Instance", "SQL_Server_2022_Database", "SQL_Server_2022_Instance"],
    "windows-server": ["Windows_2012_and_2012_R2_DC", "Windows_2012_and_2012_R2_MS", "Windows_Server_2016_", "Windows_Server_2019_", "Windows_Server_2022_", "Windows_Server_2025_", "Windows_Server_DNS_"],
    "linux": ["Amazon_Linux_2023", "CAN_Ubuntu_18", "CAN_Ubuntu_22", "CAN_Ubuntu_24", "Canonical_Ubuntu_20", "Oracle_Linux_7", "Oracle_Linux_8", "Oracle_Linux_9", "RHEL_7_", "RHEL_8_", "RHEL_9_", "RHEL_10_", "SLES_12_", "SLES_15_", "TOSS_4_"],
}
def sha(path):
 h=hashlib.sha256();
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1<<20),b''): h.update(b)
 return h.hexdigest()
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--ledger',type=Path,required=True); ap.add_argument('--source-dir',type=Path,required=True); ap.add_argument('--root',type=Path,required=True); args=ap.parse_args()
 rows=[json.loads(x) for x in args.ledger.read_text().splitlines() if x.strip()]; by=defaultdict(list)
 for r in rows: by[r['source_archive']].append(r)
 archives={p.name:p for p in args.source_dir.glob('*.zip')}
 result={}
 for family,patterns in PATTERNS.items():
  names=sorted(n for n in by if any(p in n for p in patterns)); doc=yaml.safe_load((args.root/'families'/f'{family}.yaml').read_text())
  got=[]
  assert len(doc['benchmarks'])==len(names),(family,'benchmark count')
  for b in doc['benchmarks']:
   assert b['source_archive'] in names,(family,b['source_archive'])
   assert b['source_archive_sha256']==sha(archives[b['source_archive']]),(family,b['source_archive'])
   source=by[b['source_archive']]; assert b['source_rule_count']==len(source)
   expected={r['source_rule_id'] for r in source}; actual={r['source_rule_id'] for r in b['rule_membership']}; assert expected==actual,(family,b['source_archive'],len(expected),len(actual))
   for r in b['rule_membership']:
    original=next(x for x in source if x['source_rule_id']==r['source_rule_id'])
    for field in ('go_conversion_status','generated_rule_present','generated_assessment_present','schema_validation'):
     assert r[field]==original[field],(family,r['source_rule_id'],field)
   got.extend(actual)
  assert len(got)==len(set(got)),(family,'duplicate source IDs')
  metrics=doc['metrics']; assert metrics['source_rules']==len(got); assert metrics['explicit_holds']==sum(r['go_conversion_status']=='held' for r in rows if r['source_rule_id'] in set(got)); assert metrics['unresolved_adjudication_groups']==len(doc['mechanical_candidates'])
  all_benchmark_ids={r['source_benchmark_id'] for r in rows}
  for excluded in doc.get('excluded_related_benchmarks',[]): assert excluded['benchmark_id'] in all_benchmark_ids, excluded['benchmark_id']
  result[family]={'benchmarks':len(names),'source_rules':len(got),'candidate_groups':len(doc['mechanical_candidates']),'holds':metrics['explicit_holds']}
 lifecycle=yaml.safe_load((args.root/'lifecycle-maintenance.yaml').read_text())
 candidate_ids=set()
 for family in PATTERNS:
  family_doc=yaml.safe_load((args.root/'families'/f'{family}.yaml').read_text())
  candidate_ids.update(c['id'] for c in family_doc['mechanical_candidates'])
 for scenario in lifecycle['scenarios']:
  for section in ('inherited_policy_requirements','parameter_overrides'):
   for item in scenario.get(section,[]):
    assert item['policy_requirement_candidate'] in candidate_ids,(scenario['id'],item['policy_requirement_candidate'])
 print(json.dumps({'status':'PASS','families':result,'lifecycle_candidate_references':'PASS'},indent=2))
if __name__=='__main__': main()
