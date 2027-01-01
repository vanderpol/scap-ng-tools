#!/usr/bin/env python3
"""Independently validate effective published SQL semantics.

This check does not trust the copied source_semantics block in published YAML. It
recomputes expected title/severity/Policy statement/Assessment mode/scope,
applicability target, and parameter bindings from the source projection plus the
candidate Policy, then compares those effective fields to the publication.
"""
from __future__ import annotations
import argparse, hashlib, json, pathlib, yaml

def canon(x): return json.dumps(x,sort_keys=True,separators=(',',':'))
def digest(x): return hashlib.sha256(canon(x).encode()).hexdigest()
def mode(row):
 if not row.get('generated_assessment_present'): return 'conversion_hold'
 return 'manual' if str(row.get('generated_assessment_id') or '').endswith('manual-assessment') else 'automated'
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--policy',type=pathlib.Path,required=True); ap.add_argument('--published',type=pathlib.Path,required=True); ap.add_argument('--out',type=pathlib.Path,required=True); args=ap.parse_args()
 policy=yaml.safe_load(args.policy.read_text()); family=yaml.safe_load((args.root/'families/sql-server.yaml').read_text()); source_bm={b['benchmark_id']:b for b in family['benchmarks']}; source_rule={r['source_rule_id']:(b,r) for b in family['benchmarks'] for r in b['rule_membership']}; policy_req={r['id']:r for r in policy['policy']['requirements']}; policy_rule={r['source_ref']['source_rule_id']:r for r in policy['rules']}; assessments={a['id']:a for a in policy['assessments']}; errors=[]; records=[]
 for file in sorted((args.published/'benchmarks').glob('*.yaml')):
  pub=yaml.safe_load(file.read_text()); bid=pub['source_identity']['source_benchmark_id']; sb=source_bm[bid]; out_rules={r['source_identity']['source_rule_id']:r for r in pub['rules']}
  for sid,sr in [(r['source_rule_id'],r) for r in sb['rule_membership']]:
   if sid not in out_rules: errors.append(('missing_rule',file.name,sid)); continue
   out=out_rules[sid]; pr=policy_rule[sid]; req=policy_req[pr['requirement_ref']]; aid=out['assessment']; a=next((x for x in pub['assessments'] if x['id']==aid),None); eb=next(x for x in policy['benchmarks'] if x['source_benchmark_id']==bid); app=next(x for x in pub['applicabilities'] if x['id']==out['applicability']); target=eb['target']; expected={'source_rule_id':sid,'source_benchmark_id':bid,'title':sr.get('title'),'severity':sr.get('severity'),'policy_requirement_statement':req['statement'],'assessment_mode':mode(sr),'assessment_scope':target['scope'],'applicability_id':f"sql{target['version']}.{'database' if target['scope']=='database' else 'instance'}",'applicability_target':target,'parameters':pr.get('parameters',{})}
   actual={'source_rule_id':(out.get('source_identity') or {}).get('source_rule_id'),'source_benchmark_id':(out.get('source_identity') or {}).get('source_benchmark_id'),'title':out.get('title'),'severity':out.get('severity'),'policy_requirement_statement':out.get('policy_requirement_statement'),'assessment_mode':a.get('mode') if a else None,'assessment_scope':a.get('scope') if a else None,'applicability_id':out.get('applicability'),'applicability_target':app.get('target'),'parameters':out.get('parameters',{})}
   if expected!=actual: errors.append(('effective_semantics_mismatch',file.name,sid,expected,actual))
   records.append({'source_rule_id':sid,'published_file':file.name,'effective_digest':digest(actual),'expected_digest':digest(expected),'match':expected==actual})
 report={'format':'scap-ng.effective-semantics/0.5.0-research','status':'PASS' if not errors and len(records)==209 else 'FAIL','rules_checked':len(records),'effective_projection_matches':sum(r['match'] for r in records),'source_metadata_block_used_for_effective_decision':False,'runtime_qualification':'unqualified','errors':errors,'records':records,'interpretation':'Independent structural effective-semantics projection; not scanner execution or full XCCDF/OVAL equivalence.'}
 args.out.write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps({k:v for k,v in report.items() if k not in ('records','errors')},indent=2)); return 0 if report['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
