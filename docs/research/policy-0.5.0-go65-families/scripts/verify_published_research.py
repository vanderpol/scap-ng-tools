#!/usr/bin/env python3
"""Verify the isolated standalone SQL publisher output and deterministic rebuild."""
from __future__ import annotations
import argparse, hashlib, json, pathlib, subprocess, sys, tempfile, yaml

SEMANTIC_FIELDS=('title','severity','identifiers','references','source_checks','source_check_ids','source_definition_ids','source_test_ids','oval_test_types','oval_expression_types','go_conversion_status','generated_rule_present','generated_assessment_present','schema_validation','precise_blocker','go_hold_class')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--published',type=pathlib.Path,required=True); ap.add_argument('--policy',type=pathlib.Path); ap.add_argument('--determinism-check',action='store_true'); args=ap.parse_args(); errors=[]
 family=yaml.safe_load((args.root/'families/sql-server.yaml').read_text()); source_bm={b['benchmark_id']:b for b in family['benchmarks']}; source_rule={r['source_rule_id']:(b,r) for b in family['benchmarks'] for r in b['rule_membership']}
 files=sorted((args.published/'benchmarks').glob('*.yaml')); seen=set()
 for p in files:
  d=yaml.safe_load(p.read_text()); si=d.get('source_identity',{}); bid=si.get('source_benchmark_id'); sb=source_bm.get(bid)
  if sb is None: errors.append(('unknown_source_benchmark',p.name,bid)); continue
  if d.get('status')!='research_only_runtime_unqualified' or not d.get('publication',{}).get('standalone'): errors.append(('not_standalone_research',p.name))
  for f in ('source_archive','source_archive_sha256'):
   if si.get(f)!=sb[f]: errors.append(('benchmark_source_identity_mismatch',p.name,f))
  if d.get('publication',{}).get('digest')!='sha256:'+sb['source_archive_sha256']: errors.append(('benchmark_digest_mismatch',p.name))
  aids={a.get('id') for a in d.get('assessments',[])}; appids={a.get('id') for a in d.get('applicabilities',[])}; profileids={p.get('id') for p in d.get('profiles',[])}
  if d.get('default_profile') not in profileids: errors.append(('dangling_profile',p.name))
  def walk(x):
   if isinstance(x,dict):
    if 'assessment' in x and x['assessment'] not in aids: errors.append(('dangling_applicability_assessment',p.name,x['assessment']))
    for v in x.values(): walk(v)
   elif isinstance(x,list):
    for v in x: walk(v)
  for a in d.get('applicabilities',[]): walk(a.get('expression'))
  actual_ids=[]; local_ids=set()
  for r in d.get('rules',[]):
   rid=r.get('id'); sid=(r.get('source_identity') or {}).get('source_rule_id'); actual_ids.append(sid)
   if rid in local_ids: errors.append(('rule_id_collision',p.name,rid))
   local_ids.add(rid)
   if r.get('assessment') not in aids: errors.append(('dangling_rule_assessment',p.name,rid))
   if r.get('applicability') not in appids: errors.append(('dangling_rule_applicability',p.name,rid))
   if 'requirement_ref' in r: errors.append(('policy_dependency_in_standalone_rule',p.name,rid))
   original=source_rule.get(sid)
   if not original: errors.append(('unknown_source_rule',p.name,sid)); continue
   ob,orow=original
   if ob['benchmark_id']!=bid: errors.append(('wrong_source_membership',p.name,sid))
   for k in SEMANTIC_FIELDS:
    if r.get('source_semantics',{}).get(k)!=orow.get(k): errors.append(('semantic_projection_mismatch',p.name,sid,k))
   if d.get('target',{}).get('scope') and r.get('scope',{}).get('target_type')!=d['target']['scope']: errors.append(('scope_mismatch',p.name,rid))
  expected=[r['source_rule_id'] for r in sb['rule_membership']]; published=[m.get('source_rule_id') for m in d.get('publication',{}).get('rule_membership',[])]
  if actual_ids!=expected or published!=expected: errors.append(('membership_order_or_set_mismatch',p.name))
  for m in d.get('publication',{}).get('rule_membership',[]):
   sid=m.get('source_rule_id'); ob=source_rule.get(sid,(None,None))[0]
   if ob is None: errors.append(('unknown_membership_source',p.name,sid)); continue
   for k,v in [('source_benchmark_id',ob['benchmark_id']),('source_archive',ob['source_archive']),('source_archive_sha256',ob['source_archive_sha256'])]:
    if m.get(k)!=v: errors.append(('membership_identity_mismatch',p.name,sid,k))
   seen.add(sid)
 if len(seen)!=209: errors.append(('source_rule_coverage',len(seen)))
 report={'status':'PASS' if not errors else 'FAIL','benchmarks':len(files),'source_rules_covered':len(seen),'errors':errors,'determinism_checked':False,'interpretation':'Research publication verification only; no runtime or normative schema qualification.'}
 if args.determinism_check:
  with tempfile.TemporaryDirectory(prefix='scap-ng-policy-publish-') as t:
   cmd=[sys.executable,str(args.root/'scripts/publish_standalone_research.py'),'--out',t] + (['--policy',str(args.policy)] if args.policy else [])
   run=subprocess.run(cmd,capture_output=True,text=True)
   if run.returncode!=0: errors.append(('deterministic_rebuild_failed',run.stderr)); report['status']='FAIL'
   else:
    generated=pathlib.Path(t)
    for p in files:
     q=generated/'benchmarks'/p.name
     if not q.exists() or q.read_bytes()!=p.read_bytes(): errors.append(('non_deterministic_output',p.name))
    if (generated/'comparison.json').read_bytes()!=(args.published/'comparison.json').read_bytes(): errors.append(('non_deterministic_comparison','comparison.json'))
    report['determinism_checked']=True; report['status']='PASS' if not errors else 'FAIL'
 if args.published/'verification.json': (args.published/'verification.json').write_text(json.dumps(report,indent=2)+'\n')
 print(json.dumps(report,indent=2)); return 0 if report['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
