#!/usr/bin/env python3
"""Audit every fuzzy Policy Element for internally contradictory source titles."""
from __future__ import annotations
import argparse, collections, itertools, json
from pathlib import Path
import yaml
from review_sample_semantics import compare

def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 results=[]; counts=collections.Counter(); fuzzy=0
 for path in sorted((a.root/'policy-elements').glob('*.yaml')):
  e=yaml.safe_load(path.read_text())['policy_element']
  if e.get('match_status')=='exact': continue
  fuzzy+=1; occ=e.get('source_occurrences',[]); pairs=[]
  for left,right in itertools.combinations(occ,2):
   label,reason,score=compare(left.get('source_title',''),right.get('source_title',''))
   if label in ('reject','review'):
    pairs.append({'label':label,'reason':reason,'score':round(score,4),'left_rule':left.get('source_rule'),'right_rule':right.get('source_rule'),'left_title':left.get('source_title'),'right_title':right.get('source_title')})
  if pairs:
   status='split_or_review_required' if any(x['label']=='reject' for x in pairs) else 'review_required'
   counts[status]+=1
   results.append({'policy_element_id':e['policy_element_id'],'assessment_match_id':e.get('assessment_match_id'),'status':status,'source_occurrences':len(occ),'pairs':pairs[:20]})
  else: counts['no_title_conflict_detected']+=1
 out={'format':'scap-ng-0.5-policy-research/fuzzy-element-audit/1','status':'provisional-risk-audit','fuzzy_elements':fuzzy,'risk_counts':dict(counts),'results':results,'holds':['Title contradiction is a split signal, not a complete semantic verdict.','Assessment bodies and source discussions still require review.']}
 a.output.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n');print(json.dumps({'fuzzy_elements':fuzzy,'risk_counts':dict(counts),'risk_records':len(results)},indent=2))
if __name__=='__main__':main()
