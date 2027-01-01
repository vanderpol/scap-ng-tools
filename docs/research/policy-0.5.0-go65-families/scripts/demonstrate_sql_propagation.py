#!/usr/bin/env python3
"""Demonstrate one shared Policy statement propagating to multiple SQL publications."""
from __future__ import annotations
import argparse, copy, json, pathlib, subprocess, sys, tempfile, yaml

def load_rules(out):
 result={}
 for p in sorted((out/'benchmarks').glob('*.yaml')):
  d=yaml.safe_load(p.read_text())
  for r in d['rules']: result[r['source_identity']['source_rule_id']]={'file':p.name,'rule_id':r['id'],'statement':r.get('policy_requirement_statement'),'benchmark_id':d['source_identity']['source_benchmark_id']}
 return result
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--policy',type=pathlib.Path,required=True); ap.add_argument('--out',type=pathlib.Path,required=True); args=ap.parse_args()
 policy=yaml.safe_load(args.policy.read_text()); target='PR-CAND-1DE25D2FC83F'; req=next(x for x in policy['policy']['requirements'] if x['id']==target); before=req['statement']; after=before+' The approved ownership boundary must be documented for each publication.'; affected=set(req['source_rule_ids']); args.out.mkdir(parents=True,exist_ok=True)
 with tempfile.TemporaryDirectory(prefix='scap-ng-propagation-') as t:
  t=pathlib.Path(t); before_policy=t/'before.yaml'; after_policy=t/'after.yaml'; before_policy.write_text(yaml.safe_dump(policy,sort_keys=False,default_flow_style=False,allow_unicode=True)); changed=copy.deepcopy(policy); next(x for x in changed['policy']['requirements'] if x['id']==target)['statement']=after; after_policy.write_text(yaml.safe_dump(changed,sort_keys=False,default_flow_style=False,allow_unicode=True)); before_out=t/'before-out'; after_out=t/'after-out'; pub=args.root/'scripts/publish_standalone_research.py'
  for pp,oo in [(before_policy,before_out),(after_policy,after_out)]:
   run=subprocess.run([sys.executable,str(pub),'--policy',str(pp),'--out',str(oo)],capture_output=True,text=True)
   if run.returncode: raise SystemExit(run.stderr)
  b=load_rules(before_out); a=load_rules(after_out)
  records=[]
  for sid in sorted(affected): records.append({'source_rule_id':sid,'publication':b[sid]['file'],'rule_id':b[sid]['rule_id'],'before_statement':b[sid]['statement'],'after_statement':a[sid]['statement'],'changed':b[sid]['statement']!=a[sid]['statement']})
  report={'format':'scap-ng.sql-policy-propagation/0.5.0-research','status':'PASS' if all(x['changed'] for x in records) else 'FAIL','policy_requirement_id':target,'before_statement':before,'after_statement':after,'affected_source_rules':len(affected),'affected_publications':sorted({x['publication'] for x in records}),'membership_preserved':all(b[s]['benchmark_id']==a[s]['benchmark_id'] and b[s]['rule_id']==a[s]['rule_id'] for s in affected),'records':records,'interpretation':'Build-time propagation demonstration only; it does not approve semantic equivalence or labor savings.'}
  (args.out/'propagation-report.yaml').write_text(yaml.safe_dump(report,sort_keys=False,default_flow_style=False,allow_unicode=True));
  # Human-readable before/after publication fragments.
  (args.out/'before-publication-fragments.yaml').write_text(yaml.safe_dump({'policy_requirement_id':target,'publications':[b[s] for s in sorted(affected)]},sort_keys=False,default_flow_style=False,allow_unicode=True)); (args.out/'after-publication-fragments.yaml').write_text(yaml.safe_dump({'policy_requirement_id':target,'publications':[a[s] for s in sorted(affected)]},sort_keys=False,default_flow_style=False,allow_unicode=True))
  diff=[]
  for x in records: diff += [f"--- {x['publication']}:{x['rule_id']}",f"+++ {x['publication']}:{x['rule_id']}",f"- {x['before_statement']}",f"+ {x['after_statement']}",""]
  (args.out/'publication-diff.patch').write_text('\n'.join(diff))
 print(yaml.safe_dump(report,sort_keys=False,default_flow_style=False,allow_unicode=True)); return 0 if report['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
