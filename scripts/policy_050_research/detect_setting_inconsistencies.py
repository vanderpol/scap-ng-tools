#!/usr/bin/env python3
"""Find repeated automated settings whose required values disagree.

This is a conservative detector: it only compares exact capability/object
selectors and requirement field names/operators. It reports conflicts for DISA
review; it does not decide which value is correct.
"""
from __future__ import annotations
import argparse, collections, json, pathlib, re
from typing import Any
import yaml

def canon(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def walk_fields(node: Any, path: str = ""):
    if isinstance(node, dict):
        for k,v in node.items():
            p=f"{path}.{k}" if path else k
            yield from walk_fields(v,p)
    elif isinstance(node, list):
        for i,v in enumerate(node): yield from walk_fields(v,f"{path}[{i}]")
    else: yield path,node

def title_signature(title: Any) -> str:
    text = str(title or "").lower()
    text = re.sub(r"\b(?:20\d\d|\d+(?:\.\d+)?)\b", "<version>", text)
    text = re.sub(r"[^a-z0-9_<>]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()

def object_selector(obj: Any) -> Any:
    # Object values identify the target setting and are intentionally retained.
    return obj

def requirement_fingerprints(require: Any) -> tuple[str, tuple[tuple[str,str],...]]:
    fields = require.get("fields", {}) if isinstance(require, dict) else {}
    operators=[]; values=[]
    if isinstance(fields,dict):
        for name, spec in sorted(fields.items()):
            if isinstance(spec,dict):
                for op, operand in sorted(spec.items()):
                    operators.append((str(name),str(op)))
                    values.append((str(name)+"."+str(op),canon(operand)))
            else:
                operators.append((str(name),"literal")); values.append((str(name),canon(spec)))
    return canon(operators), tuple(values)

def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=pathlib.Path);p.add_argument('--output',type=pathlib.Path,required=True);a=p.parse_args()
 assessments={p.stem: yaml.safe_load(p.read_text()) for p in (a.root/'shared'/'assessments').glob('*.yaml')}
 # Use IDs from files, not filenames, in case a future exporter changes naming.
 assessments={d.get('id'):d for d in assessments.values() if d.get('id')}
 occurrences=collections.defaultdict(list)
 for pth in (a.root/'policy-elements').glob('*.yaml'):
  e=yaml.safe_load(pth.read_text())['policy_element']
  for o in e.get('source_occurrences',[]):
   aid=o.get('strict_assessment_id')
   if aid: occurrences[aid].append({'policy_element_id':e['policy_element_id'],'source_stig':o.get('source_stig'),'source_rule':o.get('source_rule'),'source_title':o.get('source_title')})
 # First collect tests, then aggregate values per Assessment.  A single
 # Assessment may legitimately contain several tests for one object (for
 # example, the six legal-notice fragments); comparing those tests as if they
 # were competing source requirements creates a false conflict.
 groups=collections.defaultdict(lambda: collections.defaultdict(list)); tests_seen=0
 for aid,d in assessments.items():
  if d.get('mode')!='automated': continue
  for test_id,t in (d.get('tests') or {}).items():
   cap=t.get('capability'); obj=t.get('object'); req=t.get('require') or {}
   if not cap or obj is None: continue
   op_sig,val_sig=requirement_fingerprints(req)
   key_data={'capability':cap,'object':object_selector(obj),'field_operators':op_sig}
   if str(cap).startswith('iosxe.') or str(cap) == 'windows.registry':
    key_data['test_title']=title_signature(t.get('test_title'))
   key=canon(key_data)
   record={'assessment_id':aid,'test_id':test_id,'capability':cap,'object':obj,'operators':op_sig,'required_values':canon(val_sig),'occurrences':occurrences.get(aid,[]),'assessment_title':d.get('assessment_title')}
   groups[key][aid].append(record); tests_seen+=1
 conflicts=[]
 for key,by_assessment in groups.items():
  # Compare the complete requirement set contributed by each Assessment, not
  # individual sibling tests within the same Assessment.
  recs=[]
  for aid,test_records in by_assessment.items():
   values=tuple(sorted({r['required_values'] for r in test_records}))
   first=test_records[0]
   recs.append({**first,'test_id':None,'test_count':len(test_records),'test_ids':[r['test_id'] for r in test_records],'required_values':canon(values),'test_variants':test_records})
  value_keys={r['required_values'] for r in recs}
  source_rows=[o for r in recs for o in r['occurrences']]
  source_pairs={(o.get('source_stig'),o.get('source_rule')) for o in source_rows}
  stigs={o.get('source_stig') for o in source_rows}
  if len(value_keys)>1 and len(source_pairs)>1:
   cap=str(recs[0]['capability'])
   high_confidence=cap in {'unix.sysctl','windows.registry','windows.passwordpolicy','windows.lockoutpolicy','unix.password'} and all('input' not in v['required_values'] for v in recs) and not any('mount_options' in v['operators'] or 'version_' in v['operators'] or 'version' in str(v.get('assessment_title','')).lower() for v in recs)
   conflicts.append({'setting_key':key,'capability':cap,'high_confidence_setting_family':high_confidence,'assessment_count':len(recs),'source_rule_count':len(source_pairs),'stig_count':len(stigs),'variants':recs})
 conflicts.sort(key=lambda x:(-x['source_rule_count'],-x['stig_count'],x['capability']))
 out={'format':'scap-ng-0.5-policy-research/setting-conflicts/1','status':'research-review-required','automated_tests_seen':tests_seen,'setting_groups':len(groups),'conflict_group_count':len(conflicts),'high_confidence_conflict_group_count':sum(c.get('high_confidence_setting_family') for c in conflicts),'conflict_source_rule_count':len({(o.get('source_stig'),o.get('source_rule')) for c in conflicts for v in c['variants'] for o in v['occurrences']}),'conflicts':conflicts,'holds':['Same selector does not prove same normative intent when query semantics differ.','Manual Assessments and embedded shell/query literals require a separate detector.','Conflicts may be legitimate version/platform exceptions; DISA must adjudicate.']}
 a.output.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n'); print(json.dumps({k:out[k] for k in ['automated_tests_seen','setting_groups','conflict_group_count','conflict_source_rule_count']},indent=2))
if __name__=='__main__':main()
