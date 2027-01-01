#!/usr/bin/env python3
"""Generate the complete SQL Server research Policy and adjudication matrix."""
from __future__ import annotations
import argparse, copy, hashlib, json, pathlib, re
from collections import defaultdict
import yaml

def hid(value): return hashlib.sha256(value.encode()).hexdigest()[:12].upper()
def sv(source_rule_id):
 m=re.search(r'(SV-\d+r\d+)',source_rule_id); return m.group(1) if m else 'SRC-'+hid(source_rule_id)
def scope_for(benchmark): return benchmark['target']['scope']
def app_for(benchmark): return f"sql{benchmark['target']['version']}.{'database' if scope_for(benchmark)=='database' else 'instance'}"
def infer_mode(row):
 if not row.get('generated_assessment_present'): return 'conversion_hold'
 aid=str(row.get('generated_assessment_id') or '')
 return 'manual' if aid.endswith('manual-assessment') else 'automated'
def normalize_title(title):
 return re.sub(r'[^a-z0-9]+',' ',title.lower()).strip()
def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--out-policy',type=pathlib.Path,required=True); ap.add_argument('--out-matrix',type=pathlib.Path,required=True); args=ap.parse_args()
 root=args.root; family=yaml.safe_load((root/'families/sql-server.yaml').read_text()); example=yaml.safe_load((root/'examples/sql-server-policy.yaml').read_text())
 source_bm={b['benchmark_id']:b for b in family['benchmarks']}; rows=[]
 for b in family['benchmarks']:
  for r in b['rule_membership']:
   rows.append((b,r))
 source_to_group={}; groups={}
 for c in family['mechanical_candidates']:
  groups[c['id']]=c
  for sid in c['source_rule_ids']: source_to_group[sid]=c['id']
 # All 209 source Rules receive exactly one explicit provisional adjudication.
 matrix_rows=[]
 for b,r in [(b,r) for b in family['benchmarks'] for r in b['rule_membership']]:
  sid=r['source_rule_id']; gid=source_to_group.get(sid); c=groups.get(gid); eb=next(x for x in example['benchmarks'] if x['source_benchmark_id']==b['benchmark_id']); scope=eb['target']['scope']
  members=[(bb,rr) for bb,rr in [(bb,rr) for bb in family['benchmarks'] for rr in bb['rule_membership']] if source_to_group.get(rr['source_rule_id'])==gid] if gid else [(b,r)]
  scopes=sorted({next(x for x in example['benchmarks'] if x['source_benchmark_id']==bb['benchmark_id'])['target']['scope'] for bb,rr in members})
  if r['go_conversion_status']=='held': disp='conversion_hold'; conf='high'; rationale='Explicit current-Go hold; no Policy normalization may promote it to executable content.'
  elif not r.get('oval_test_types'): disp='manual_or_source_only'; conf='high'; rationale='No OVAL Test type in source projection; preserve manual/source-only disposition.'
  elif c and c['classification']=='shared_requirement_different_technical_implementation_candidate': disp='shared_requirement_different_technical_implementation_candidate'; conf='medium'; rationale='Same normalized title but differing technical implementation signatures; Policy intent candidate only.'
  elif c: disp='shared_requirement_same_implementation_candidate'; conf='medium'; rationale='Same normalized title and candidate source grouping; Assessment reuse is not inferred.'
  else: disp='publication_specific'; conf='high'; rationale='No cross-Benchmark mechanical candidate; retain independent Policy requirement.'
  matrix_rows.append({'source_rule_id':sid,'source_benchmark_id':b['benchmark_id'],'source_archive':b['source_archive'],'source_archive_sha256':b['source_archive_sha256'],'title':r['title'],'source_scope':scope,'source_check_ids':r.get('source_check_ids',[]),'source_definition_ids':r.get('source_definition_ids',[]),'source_test_ids':r.get('source_test_ids',[]),'oval_test_types':r.get('oval_test_types',[]),'oval_expression_types':r.get('oval_expression_types',[]),'go_conversion_status':r['go_conversion_status'],'generated_rule_present':r['generated_rule_present'],'generated_assessment_present':r['generated_assessment_present'],'schema_validation':r['schema_validation'],'candidate_policy_requirement_id':gid or 'PR-SQL-SOURCE-'+hid(sid),'candidate_group_size':len(members),'candidate_scopes':scopes,'semantic_disposition':disp,'confidence':conf,'adjudication_method':'ai_assisted_source_screen','adjudication_status':'provisional_research_decision_requires_owner_or_domain_expert_confirmation','rationale':rationale,'assessment_reuse_decision':'do_not_reuse_without_independent_technical_adjudication'})
 # policy requirements in stable first-seen order
 by_req=defaultdict(list)
 for row in matrix_rows: by_req[row['candidate_policy_requirement_id']].append(row)
 requirements=[]
 password_ids={'xccdf_navy.navwar.niwcatlantic.scc.ms_rule_SV-213964r1112499_rule','xccdf_navy.navwar.niwcatlantic.scc.ms_rule_SV-271307r1109241_rule'}
 for pid,members in by_req.items():
  shared=len(members)>1; statement=members[0]['title']; same_title=len({m['title'] for m in members})==1
  req={'id':pid,'statement':statement,'title':statement,'source_rule_ids':[m['source_rule_id'] for m in members],'candidate_size':len(members),'adjudication':{'status':'provisional_research_decision_requires_owner_or_domain_expert_confirmation','method':'ai_assisted_source_screen','confidence':members[0]['confidence'],'disposition':members[0]['semantic_disposition'],'rationale':members[0]['rationale']},'ownership':{'statement':'policy_requirement' if shared else 'publication_rule','title':'policy_requirement' if shared and same_title else 'publication_rule','parameters':'policy_requirement','rationale':'publication_rule','severity':'publication_rule','checks':'assessment_implementation','fixes':'publication_rule'},'parameters':[],'assessments':[]}
  if password_ids.intersection(req['source_rule_ids']): req['parameters']=[{'id':'password.minimum_length','datatype':'integer','owner':'policy_requirement','default':15,'allowed':'8..256','source_status':'owner_defined_research_demo_not_explicit_in_current_family_projection'}]
  requirements.append(req)
 # benchmark metadata/applicability from corrected example
 eb_by_source={b['source_benchmark_id']:b for b in example['benchmarks']}; apps=copy.deepcopy(example['applicabilities']); assessments=copy.deepcopy(example['assessments']); rules=[]; policy_membership=[]
 # index source matrix
 m_by_sid={m['source_rule_id']:m for m in matrix_rows}
 for b in family['benchmarks']:
  eb=eb_by_source[b['benchmark_id']]; app=eb['applicability']; target=eb['target']
  for r in b['rule_membership']:
   sid=r['source_rule_id']; m=m_by_sid[sid]; aid='assessment.sql.source-'+hid(sid); mode='manual' if str(r.get('generated_assessment_id') or '').endswith('manual-assessment') else ('automated' if r.get('generated_assessment_present') else 'conversion_hold')
   a={'id':aid,'mode':mode,'scope':target['scope'],'source_ref':{'source_rule_id':sid},'source_generated_assessment_id':r.get('generated_assessment_id'),'qualification':'runtime_unqualified'}
   a['evaluate']=({'procedure':'Preserve source manual procedure; independent authoring required.'} if mode=='manual' else ({'hold':r.get('precise_blocker') or 'source Rule did not emit an Assessment'} if mode=='conversion_hold' else {'source_generated_assessment_id':r.get('generated_assessment_id')}))
   assessments.append(a)
   rid=f'rule.{eb["id"]}.{sv(sid)}'; req=next(x for x in requirements if x['id']==m['candidate_policy_requirement_id']); req['assessments'].append(aid)
   params={'password.minimum_length':15} if sid in password_ids else {}
   rule={'id':rid,'requirement_ref':req['id'],'title':r['title'],'applicability':app,'assessment':aid,'automation_disposition':'manual_only' if mode in ('manual','conversion_hold') else 'automatable','scope':{'target_type':target['scope'],'result_model':'one_benchmark_score_per_host_run','observation_key':['host_id','instance_id','database_id']},'parameters':params,'source_ref':{'source_rule_id':sid},'adjudication_ref':sid,'semantic_disposition':m['semantic_disposition'],'adjudication_status':m['adjudication_status'],'adjudication_confidence':m['confidence'],'adjudication_rationale':m['rationale'],'ownership':req['ownership'],'applicability_inheritance':'benchmark_and_rule_local_AND'}
   rules.append(rule); policy_membership.append((b['benchmark_id'],rid,sid))
 benchmarks=[]
 for b in example['benchmarks']:
  nb=copy.deepcopy(b); nb['publication']['rule_membership']=[]; nb['corpus_membership_complete']=True; benchmarks.append(nb)
  for bid,rid,sid in [x for x in policy_membership if x[0]==b['source_benchmark_id']]: nb['publication']['rule_membership'].append({'rule_ref':rid,'source_rule_id':sid,'source_benchmark_id':b['source_benchmark_id'],'source_archive':b['source_archive'],'source_archive_sha256':b['source_archive_sha256']})
 policy={'format':'scap-ng.policy-repository/0.5.0-research-complete','status':'proposed_not_normative_provisional_adjudication','family':'sql-server','corpus_membership':{'source_family_file':'../families/sql-server.yaml','source_benchmarks':4,'source_rules':209,'complete_source_membership':True,'all_source_ids_preserved':True},'policy':{'namespace':'disa-research','id':'sql-server-complete-candidate','title':'SQL Server shared security requirements (complete research candidate)','requirements':requirements},'applicabilities':apps,'assessments':assessments,'benchmarks':benchmarks,'rules':rules,'ownership_contract':{'statement':{'owner':'policy_requirement_for_shared_intent','rule_role':'publication_projection_or_explicit_exception'},'title':{'owner':'policy_requirement_when_shared_else_publication_rule'},'parameters':{'owner':'policy_requirement_definition','override_owner':'publication_rule_binding','implicit_casts':False},'rationale':{'owner':'publication_rule_until_expert_adopts_shared_rationale'},'severity':{'owner':'publication_rule'},'checks':{'owner':'assessment_implementation'},'fixes':{'owner':'publication_rule'},'applicability':{'owner':'benchmark_and_rule_inherited_AND'}},'research_controls':{'adjudication_matrix':'../adjudication/sql-server-adjudication.yaml','semantic_equivalence_approved':False,'assessment_reuse_approved':False,'measured_labor_savings':False,'runtime_qualification':'unqualified','source_metadata_is_not_effective_semantics':True},'conversion_trace':{'source_family_projection':'../families/sql-server.yaml','converter_commit':'f6e67229004f020ed415d09fa04b683f5915b2c3'}}
 args.out_policy.parent.mkdir(parents=True,exist_ok=True); args.out_matrix.parent.mkdir(parents=True,exist_ok=True); args.out_policy.write_text(yaml.safe_dump(policy,sort_keys=False,default_flow_style=False,allow_unicode=True)); args.out_matrix.write_text(yaml.safe_dump({'format':'scap-ng.sql-adjudication/0.5.0-research','status':'provisional_ai_assisted_not_expert_approved','family':'sql-server','source_rules':len(matrix_rows),'candidate_policy_requirements':len(requirements),'shared_candidate_groups':sum(1 for x in requirements if x['candidate_size']>1),'matrix':matrix_rows,'interpretation':'AI-assisted source screening is explicit and reviewable; it is not independent expert semantic equivalence or runtime qualification.'},sort_keys=False,default_flow_style=False,allow_unicode=True))
 print(json.dumps({'source_rules':len(matrix_rows),'policy_requirements':len(requirements),'shared_candidate_groups':sum(1 for x in requirements if x['candidate_size']>1),'output_policy':str(args.out_policy),'output_matrix':str(args.out_matrix)},indent=2))
if __name__=='__main__': main()
