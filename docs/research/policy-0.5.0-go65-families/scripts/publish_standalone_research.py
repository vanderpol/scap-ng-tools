#!/usr/bin/env python3
"""Research-only publisher for standalone Benchmarks.

Compiles a Policy example into independent publication files while falling back to
every source Rule without an adjudicated Policy mapping. Not production schema,
converter, RI, or Studio code.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, pathlib, re, sys
from collections import defaultdict
import yaml

SEMANTIC_FIELDS = ('title','severity','identifiers','references','source_checks','source_check_ids',
                   'source_definition_ids','source_test_ids','oval_test_types','oval_expression_types',
                   'go_conversion_status','generated_rule_present','generated_assessment_present',
                   'schema_validation','precise_blocker','go_hold_class')

def digest_id(value): return hashlib.sha256(value.encode()).hexdigest()[:16]
def short_rule_id(benchmark_id, source_rule_id):
    match=re.search(r'(SV-\d+r\d+)', source_rule_id)
    token=match.group(1) if match else 'source-'+digest_id(source_rule_id)
    return f'{benchmark_id}.{token}'
def source_semantics(row): return {k: copy.deepcopy(row.get(k)) for k in SEMANTIC_FIELDS if k in row}

def validate_policy(root, policy_path):
    sys.path.insert(0, str(root/'scripts'))
    import verify_design_examples as verifier
    errors, _, _ = verifier.validate_example(policy_path, root, {}, defaultdict(set))
    if errors: raise SystemExit('policy example failed validation:\n'+'\n'.join(f'{k}: {v}' for k,v in errors))
    return yaml.safe_load(policy_path.read_text())

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--family',default='sql-server'); ap.add_argument('--policy',type=pathlib.Path); ap.add_argument('--out',type=pathlib.Path,required=True); args=ap.parse_args()
    if args.family!='sql-server': raise SystemExit('initial publisher scope is the complete SQL Server family')
    policy_path=args.policy or args.root/'examples/sql-server-policy.yaml'; policy=validate_policy(args.root,policy_path)
    family=yaml.safe_load((args.root/'families'/f'{args.family}.yaml').read_text())
    source_by_rule={r['source_rule_id']:(b,r) for b in family['benchmarks'] for r in b['rule_membership']}
    example_benchmarks={b['source_benchmark_id']:b for b in policy['benchmarks']}
    policy_rules={r['id']:r for r in policy['rules']}; policy_reqs={r['id']:r for r in policy['policy']['requirements']}; policy_assessments={a['id']:a for a in policy['assessments']}; policy_apps={a['id']:a for a in policy['applicabilities']}
    source_to_policy={}
    for b in policy['benchmarks']:
        for m in b['publication'].get('rule_membership',[]):
            if m['source_rule_id'] in source_to_policy: raise SystemExit('ambiguous policy membership: '+m['source_rule_id'])
            source_to_policy[m['source_rule_id']]=(b,m)
    args.out.mkdir(parents=True,exist_ok=True); (args.out/'benchmarks').mkdir(exist_ok=True)
    comparisons=[]; all_ids=set(); all_assessments={}; generated=[]
    for sb in family['benchmarks']:
        eb=example_benchmarks.get(sb['benchmark_id'])
        if eb is None: raise SystemExit('policy example lacks source benchmark '+sb['benchmark_id'])
        target=copy.deepcopy(eb.get('target'))
        benchmark={'format':'scap-ng.standalone-benchmark/0.5.0-research','status':'research_only_runtime_unqualified','namespace':eb['namespace'],'id':eb['id'],'version':eb['version'],'title':eb['title'],'creator':eb.get('creator'),'default_profile':eb['default_profile'],'profiles':copy.deepcopy(eb['profiles']),'target':target,'applicability':eb['applicability'],'applicabilities':copy.deepcopy(list(policy_apps.values())),'assessments':[],'rules':[],'publication':{'id':eb['publication']['id'],'digest':eb['publication']['digest'],'standalone':True,'rule_membership':[]},'source_identity':{'source_benchmark_id':sb['benchmark_id'],'source_archive':sb['source_archive'],'source_archive_sha256':sb['source_archive_sha256']},'conversion_trace':{'policy_source':policy_path.name,'source_family_projection':'families/sql-server.yaml','runtime_qualification':'unqualified'}}
        exact_semantics=True; policy_count=0; fallback_count=0; benchmark_assessments={k:copy.deepcopy(v) for k,v in policy_assessments.items()}
        for sr in sb['rule_membership']:
            sid=sr['source_rule_id']; mapped=source_to_policy.get(sid); source_row=source_by_rule[sid][1]
            if mapped:
                ebm,m=mapped; pr=policy_rules[m['rule_ref']]; rid=pr['id']; policy_count+=1; assessment_id=pr['assessment']; assessment=copy.deepcopy(policy_assessments[assessment_id]); benchmark_assessments[assessment_id]=assessment; all_assessments[assessment_id]=assessment; app_id=pr.get('applicability',eb['applicability']); params=copy.deepcopy(pr.get('parameters',{})); trace={'policy_requirement_ref':pr['requirement_ref'],'compiled':True}; scope=copy.deepcopy(pr.get('scope',{}))
            else:
                rid=short_rule_id(eb['id'],sid); fallback_count+=1; assessment_id='source-assessment-'+digest_id(sb['benchmark_id']+'|'+sid); mode='manual' if str(source_row.get('generated_assessment_id','')).endswith('manual-assessment') else ('automated' if source_row.get('generated_assessment_present') else 'conversion_hold'); assessment={'id':assessment_id,'mode':mode,'evaluate':{'source_generated_assessment_id':source_row.get('generated_assessment_id')},'qualification':'runtime_unqualified','source_identity':{'source_rule_id':sid}}; 
                if mode=='conversion_hold': assessment['evaluate']={'hold':source_row.get('precise_blocker') or 'source Rule did not emit an Assessment'}
                benchmark_assessments[assessment_id]=assessment; all_assessments[assessment_id]=assessment; app_id=eb['applicability']; params={}; scope={'target_type':target['scope'],'observation_key':['host_id','instance_id','database_id'],'result_model':'one_benchmark_score_per_host_run'}; trace={'compiled':False,'direct_source_fallback':True}
            if rid in all_ids: raise SystemExit('generated Rule ID collision: '+rid)
            all_ids.add(rid)
            rule={'id':rid,'title':source_row.get('title'),'severity':source_row.get('severity'),'policy_requirement_statement':(policy_reqs[pr['requirement_ref']]['statement'] if mapped else None),'assessment':assessment_id,'applicability':app_id,'parameters':params,'scope':scope,'source_identity':{'source_benchmark_id':sb['benchmark_id'],'source_archive':sb['source_archive'],'source_archive_sha256':sb['source_archive_sha256'],'source_rule_id':sid},'source_semantics':source_semantics(source_row),'research_trace':trace}
            if not mapped: rule.pop('policy_requirement_statement',None)
            rule['automation_disposition']=(pr.get('automation_disposition') if mapped else ('manual_only' if assessment['mode']=='manual' else ('needs_review' if assessment['mode']=='conversion_hold' else 'unreviewed')))
            if mapped: rule['policy_source']=policy_path.name
            benchmark['rules'].append(rule); benchmark['publication']['rule_membership'].append({'rule_ref':rid,'source_rule_id':sid,'source_benchmark_id':sb['benchmark_id'],'source_archive':sb['source_archive'],'source_archive_sha256':sb['source_archive_sha256']})
            if rule['source_semantics'] != source_semantics(source_row): exact_semantics=False
        benchmark['assessments']=list(benchmark_assessments.values())
        out_file=args.out/'benchmarks'/(eb['id']+'@'+eb['version'].replace('/','_')+'.yaml'); out_file.write_text(yaml.safe_dump(benchmark,sort_keys=False,default_flow_style=False,allow_unicode=True)); generated.append(out_file.name)
        comparisons.append({'benchmark_id':sb['benchmark_id'],'published_id':eb['id'],'source_rule_count':len(sb['rule_membership']),'published_rule_count':len(benchmark['rules']),'membership_exact':len(benchmark['rules'])==len(sb['rule_membership']) and [x['source_rule_id'] for x in benchmark['publication']['rule_membership']]==[x['source_rule_id'] for x in sb['rule_membership']],'semantic_projection_exact':exact_semantics,'policy_compiled_rules':policy_count,'direct_source_fallback_rules':fallback_count,'applicability_comparison':'policy inheritance emitted; source XCCDF Boolean AST not present in family projection'})
    report={'format':'scap-ng.publisher-comparison/0.5.0-research','status':'PASS' if all(x['membership_exact'] and x['semantic_projection_exact'] for x in comparisons) else 'FAIL','family':'sql-server','source_benchmarks':len(family['benchmarks']),'source_rules':sum(len(b['rule_membership']) for b in family['benchmarks']),'generated_benchmarks':generated,'comparisons':comparisons,'assessment_count':len(all_assessments),'policy_mapped_source_rules':len(source_to_policy),'direct_source_fallback_rules':sum(x['direct_source_fallback_rules'] for x in comparisons),'interpretation':'Membership and available source semantic projections are compared exactly. This is not runtime equivalence, schema qualification, or compliance evidence.'}
    (args.out/'comparison.json').write_text(json.dumps(report,indent=2)+'\n'); print(json.dumps(report,indent=2)); return 0 if report['status']=='PASS' else 1
if __name__=='__main__': raise SystemExit(main())
