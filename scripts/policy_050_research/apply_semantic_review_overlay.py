#!/usr/bin/env python3
"""Attach conservative semantic-review holds to the v3 research corpus.

No fuzzy candidate is silently promoted. The overlay records title-conflict
signals and keeps every non-exact Policy Element explicitly unadmitted.
"""
from __future__ import annotations
import argparse, copy, json, pathlib, shutil
import yaml

def main():
 p=argparse.ArgumentParser();p.add_argument('v3_root',type=pathlib.Path);p.add_argument('audit',type=pathlib.Path);p.add_argument('ai_review',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);a=p.parse_args()
 shutil.copytree(a.v3_root,a.output,dirs_exist_ok=True)
 audit=json.loads(a.audit.read_text()); by_id={r['policy_element_id']:r for r in audit['results']}
 counts={}
 for path in sorted((a.output/'policy-elements').glob('*.yaml')):
  doc=yaml.safe_load(path.read_text()); e=doc['policy_element']; rec=by_id.get(e['policy_element_id'])
  if e.get('match_status')=='exact':
   e['semantic_review_status']='exact_assessment_seed'
   e['admission_status']='structural_seed_only'
  elif rec:
   e['semantic_review_status']=rec['status']
   e['semantic_review_pair_count']=len(rec.get('pairs',[]))
   e['admission_status']='not_admitted_pending_semantic_review'
  else:
   e['semantic_review_status']='no_title_conflict_detected'
   e['admission_status']='not_admitted_pending_semantic_review'
  counts[e['semantic_review_status']]=counts.get(e['semantic_review_status'],0)+1
  path.write_text(yaml.safe_dump(doc,sort_keys=False,allow_unicode=True))
 shutil.copy2(a.audit,a.output/'review'/'fuzzy-element-audit.json')
 shutil.copy2(a.ai_review,a.output/'review'/'ai-assisted-review-pass-3.yaml')
 receipt={
  'format':'scap-ng-0.5-policy-research/semantic-review-overlay/1',
  'source_v3':str(a.v3_root), 'policy_element_count':len(list((a.output/'policy-elements').glob('*.yaml'))),
  'review_status_counts':counts,
  'holds':['AI triage is provisional, not a gold label.','No fuzzy candidate is admitted by this overlay.','Assessment bodies, parameters and runtime behavior still require review.'],
 }
 (a.output/'receipt-v4.yaml').write_text(yaml.safe_dump(receipt,sort_keys=False,allow_unicode=True))
 (a.output/'README-v4.md').write_text('# SCAP-NG 0.5.0 semantic-review overlay\n\nThis v4 research output attaches conservative semantic-review holds to v3. Non-exact candidates remain explicitly unadmitted; title signals never silently merge content.\n')
 print(json.dumps(receipt,indent=2)); return 0
if __name__=='__main__':raise SystemExit(main())
