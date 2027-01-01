#!/usr/bin/env python3
"""Fail-closed validation for proposed 0.5.0 family examples.

This validates research references against the source-complete family projections. It
never claims semantic equivalence or runtime qualification. Use verify_family_research.py
with the source ZIP directory for archive-byte validation.
"""
from __future__ import annotations
import argparse, json, pathlib, sys
from collections import defaultdict
import yaml

KINDS = ('policy_requirement', 'applicability', 'assessment', 'rule')

def walk_expr(node, assessment_ids, errors, path):
    if not isinstance(node, dict):
        errors.append(('invalid_boolean_node', path)); return
    keys = set(node)
    logical = keys & {'assessment', 'all_of', 'any_of', 'not'}
    if len(logical) != 1:
        errors.append(('invalid_boolean_operator_count', path)); return
    key = next(iter(logical))
    if key == 'assessment':
        if not isinstance(node[key], str) or node[key] not in assessment_ids:
            errors.append(('dangling_applicability_assessment', f'{path}.{key}={node[key]!r}'))
    elif key in ('all_of', 'any_of'):
        if not isinstance(node[key], list) or not node[key]:
            errors.append(('empty_boolean_list', path)); return
        for i, child in enumerate(node[key]): walk_expr(child, assessment_ids, errors, f'{path}.{key}[{i}]')
    else:
        walk_expr(node[key], assessment_ids, errors, f'{path}.not')

def add_id(ids, kind, value, path, errors):
    if not isinstance(value, str) or not value:
        errors.append(('missing_id', path)); return
    if value in ids:
        errors.append(('duplicate_id', f'{kind}:{value} at {path} and {ids[value]}'))
    else: ids[value] = path

def validate_example(path, root, global_ids, bare_ids):
    errors=[]; warnings=[]
    data=yaml.safe_load(path.read_text())
    family=data.get('family'); family_path=root/'families'/f'{family}.yaml'
    if not family_path.exists(): return [('missing_family_projection', str(family_path))], warnings, None
    source=yaml.safe_load(family_path.read_text())
    source_bm={b['benchmark_id']: b for b in source['benchmarks']}
    source_rule={r['source_rule_id']:(b,r) for b in source['benchmarks'] for r in b['rule_membership']}
    # source family must itself have one unambiguous source identity per Rule.
    if len(source_rule) != sum(b['source_rule_count'] for b in source['benchmarks']):
        errors.append(('ambiguous_source_rule_identity', family))
    policy=data.get('policy') or {}
    reqs={}; apps={}; assessments={}; rules={}
    for item in policy.get('requirements', []): add_id(reqs,'policy_requirement',item.get('id'),f'{path}:policy.requirements',errors)
    for item in data.get('applicabilities', []): add_id(apps,'applicability',item.get('id'),f'{path}:applicabilities',errors)
    for item in data.get('assessments', []): add_id(assessments,'assessment',item.get('id'),f'{path}:assessments',errors)
    for item in data.get('rules', []): add_id(rules,'rule',item.get('id'),f'{path}:rules',errors)
    # Global identity registry: exact qualified identities collide; bare cross-namespace reuse is reported.
    namespace=policy.get('namespace','')
    for kind, ids in [('policy_requirement',reqs),('applicability',apps),('assessment',assessments),('rule',rules)]:
        for value in ids:
            q=(kind, namespace, value)
            if q in global_ids: errors.append(('qualified_id_collision', f'{q} in {path} and {global_ids[q]}'))
            else: global_ids[q]=str(path)
            bare_ids[(kind,value)].add(namespace)
    for b in data.get('benchmarks',[]):
        bkey=(b.get('namespace'),b.get('id'),b.get('version'))
        if bkey in global_ids: errors.append(('qualified_benchmark_collision',f'{bkey} in {path} and {global_ids[bkey]}'))
        else: global_ids[bkey]=str(path)
        bare_ids[('benchmark',b.get('id'))].add(b.get('namespace'))
        sb=source_bm.get(b.get('source_benchmark_id'))
        if sb is None: errors.append(('unknown_source_benchmark',f'{path}:{b.get("id")}:{b.get("source_benchmark_id")}')); continue
        if b.get('source_archive') != sb['source_archive']: errors.append(('source_archive_mismatch',b.get('id')))
        if b.get('source_archive_sha256') != sb['source_archive_sha256']: errors.append(('source_archive_digest_mismatch',b.get('id')))
        pub=b.get('publication') or {}
        if pub.get('digest') != 'sha256:'+sb['source_archive_sha256']: errors.append(('publication_digest_mismatch',b.get('id')))
        if b.get('applicability') not in apps: errors.append(('dangling_benchmark_applicability',f'{b.get("id")}->{b.get("applicability")}'))
        if b.get('applicability_inheritance') != 'benchmark_and_descendants': errors.append(('missing_applicability_inheritance',b.get('id')))
        profiles={p.get('id') for p in b.get('profiles',[])}
        if b.get('default_profile') not in profiles: errors.append(('dangling_default_profile',f'{b.get("id")}->{b.get("default_profile")}'))
        memberships=pub.get('rule_membership') or []; seen_source=set(); seen_local=set()
        for m in memberships:
            sid=m.get('source_rule_id'); local=m.get('rule_ref')
            if sid in seen_source: errors.append(('duplicate_source_membership',f'{b.get("id")}:{sid}'))
            seen_source.add(sid)
            if local in seen_local: errors.append(('duplicate_local_membership',f'{b.get("id")}:{local}'))
            seen_local.add(local)
            if sid not in source_rule: errors.append(('unknown_source_rule',f'{b.get("id")}:{sid}')); continue
            actual_b, sr=source_rule[sid]
            # Exact source archive + Benchmark + Rule tuple.
            for field, expected in [('source_benchmark_id',actual_b['benchmark_id']),('source_archive',actual_b['source_archive']),('source_archive_sha256',actual_b['source_archive_sha256'])]:
                if m.get(field) != expected: errors.append(('membership_identity_mismatch',f'{b.get("id")}:{sid}:{field} expected {expected!r} got {m.get(field)!r}'))
            if actual_b['benchmark_id'] != sb['benchmark_id']: errors.append(('wrong_publication_membership',f'{b.get("id")}:{sid} belongs to {actual_b["benchmark_id"]}'))
            if local not in rules: errors.append(('dangling_rule_membership',f'{b.get("id")}->{local}'))
            else:
                r=next(x for x in data['rules'] if x.get('id')==local)
                if (r.get('source_ref') or {}).get('source_rule_id') != sid: errors.append(('rule_source_ref_mismatch',f'{local} != {sid}'))
        # Full-family mode is used by the SQL publisher output.
        if data.get('corpus_membership',{}).get('complete_source_membership'):
            expected={r['source_rule_id'] for x in source['benchmarks'] if x['benchmark_id']==sb['benchmark_id'] for r in x['rule_membership']}
            if seen_source != expected: errors.append(('complete_membership_diff',f'{b.get("id")} missing={sorted(expected-seen_source)[:5]} extra={sorted(seen_source-expected)[:5]}'))
    # All policy/Rule/Assessment/applicability references.
    req_by_id={r.get('id'):r for r in data.get('policy',{}).get('requirements',[])}
    assessment_by_id={a.get('id'):a for a in data.get('assessments',[])}
    for r in data.get('rules',[]):
        rid=r.get('id')
        if r.get('requirement_ref') not in reqs: errors.append(('dangling_policy_requirement',f'{rid}->{r.get("requirement_ref")}'))
        if r.get('assessment') not in assessments: errors.append(('dangling_rule_assessment',f'{rid}->{r.get("assessment")}'))
        if r.get('applicability') not in apps: errors.append(('dangling_rule_applicability',f'{rid}->{r.get("applicability")}'))
        if r.get('applicability_inheritance') != 'benchmark_and_rule_local_AND': errors.append(('missing_rule_inheritance',rid))
        req=req_by_id.get(r.get('requirement_ref'),{})
        if r.get('assessment') not in req.get('assessments',[]): errors.append(('rule_assessment_not_declared_by_requirement',f'{rid}->{r.get("assessment")}'))
        defs={p.get('id') for p in req.get('parameters',[])}
        for key in (r.get('parameters') or {}):
            if key not in defs: errors.append(('unknown_rule_parameter',f'{rid}:{key}'))
        a=assessment_by_id.get(r.get('assessment'),{})
        rsid=(r.get('source_ref') or {}).get('source_rule_id'); asid=(a.get('source_ref') or {}).get('source_rule_id')
        if asid and rsid and asid != rsid: errors.append(('assessment_source_ref_mismatch',f'{rid}:rule={rsid} assessment={asid}'))
        if a.get('mode')=='manual' and r.get('automation_disposition')=='automatable': errors.append(('manual_assessment_marked_automatable',rid))
    for req in data.get('policy',{}).get('requirements',[]):
        for aid in req.get('assessments',[]):
            if aid not in assessments: errors.append(('dangling_policy_assessment',f'{req.get("id")}->{aid}'))
        pids=[p.get('id') for p in req.get('parameters',[])]
        if len(pids)!=len(set(pids)): errors.append(('duplicate_parameter_definition',req.get('id')))
    for aid,a in assessment_by_id.items():
        if a.get('mode') not in ('automated','manual','conversion_hold'): errors.append(('invalid_assessment_mode',aid))
        if a.get('mode')=='automated' and not isinstance(a.get('evaluate'),dict): errors.append(('missing_automated_expression',aid))
        if a.get('mode')=='manual' and not isinstance(a.get('evaluate'),dict): errors.append(('missing_manual_procedure',aid))
        assessment_parameter_keys=set((a.get('parameters') or {}).keys())
        for r in data.get('rules',[]):
            if r.get('assessment')==aid:
                defs={p.get('id') for p in req_by_id.get(r.get('requirement_ref'),{}).get('parameters',[])}
                for key in assessment_parameter_keys:
                    if key not in defs: errors.append(('unknown_assessment_parameter',f'{aid}:{key}'))
        sid=(a.get('source_ref') or {}).get('source_rule_id')
        if sid and sid not in source_rule: errors.append(('unknown_assessment_source',f'{aid}->{sid}'))
    for ap in data.get('applicabilities',[]): walk_expr(ap.get('expression'),set(assessments),errors,f'{path}:{ap.get("id")}')
    # SQL-specific version/scope/correlation checks.
    if family=='sql-server':
        for b in data.get('benchmarks',[]):
            target=b.get('target') or {}; bid=b.get('id','')
            if target.get('product')!='sql-server' or str(target.get('version')) not in ('2016','2022') or target.get('scope') not in ('database','sql_instance'):
                errors.append(('invalid_sql_target',bid))
            expected=f'sql{target.get("version")}.{"database" if target.get("scope")=="database" else "instance"}'
            if b.get('applicability') != expected: errors.append(('sql_version_applicability_mismatch',f'{bid}->{b.get("applicability")} expected {expected}'))
            app=next((x for x in data.get('applicabilities',[]) if x.get('id')==b.get('applicability')),None)
            if app and app.get('target') != target: errors.append(('sql_applicability_target_mismatch',bid))
            for m in b.get('publication',{}).get('rule_membership',[]):
                r=next((x for x in data.get('rules',[]) if x.get('id')==m.get('rule_ref')),None)
                if r and (r.get('scope') or {}).get('target_type') != target.get('scope'): errors.append(('sql_rule_scope_mismatch',f'{bid}:{r.get("id")}'))
        for r in data.get('rules',[]):
            a=assessment_by_id.get(r.get('assessment'),{}); rs=(r.get('scope') or {}).get('target_type'); ascope=a.get('scope')
            if rs and ascope and rs != ascope: errors.append(('sql_assessment_scope_mismatch',f'{r.get("id")} rule={rs} assessment={ascope}'))
            if rs and (r.get('scope') or {}).get('observation_key') != ['host_id','instance_id','database_id']: errors.append(('sql_observation_key_mismatch',r.get('id')))
        observations=data.get('observations',[]); keys=set()
        for o in observations:
            k=(o.get('host_id'),o.get('instance_id'),o.get('database_id'),o.get('rule_id'))
            if k in keys: errors.append(('duplicate_sql_observation',str(k)))
            keys.add(k)
            if o.get('rule_id') not in rules: errors.append(('dangling_sql_observation_rule',str(k)))
    # candidate/ambiguity checks: one source Rule may not be assigned to two policy requirements.
    source_to_req=defaultdict(set)
    for r in data.get('rules',[]): source_to_req[(r.get('source_ref') or {}).get('source_rule_id')].add(r.get('requirement_ref'))
    for sid, reqset in source_to_req.items():
        if sid and len(reqset)>1: errors.append(('ambiguous_consolidation',f'{sid}->{sorted(reqset)}'))
    return errors,warnings,{'family':family,'source_rule_count':sum(b['source_rule_count'] for b in source['benchmarks']),'example_benchmarks':len(data.get('benchmarks',[]))}

def main():
    ap=argparse.ArgumentParser(); ap.add_argument('--root',type=pathlib.Path,default=pathlib.Path(__file__).parents[1]); ap.add_argument('--report',type=pathlib.Path); args=ap.parse_args()
    global_ids={}; bare_ids=defaultdict(set); errors=[]; warnings=[]; results=[]
    for path in sorted((args.root/'examples').glob('*.yaml')):
        e,w,r=validate_example(path,args.root,global_ids,bare_ids); errors.extend((path.name,)+x for x in e); warnings.extend((path.name,)+x for x in w); results.append((path.name,r))
    # Cross-namespace bare reuse is legal only because qualified identities are explicit; report it.
    cross_namespace={f'{k[0]}:{k[1]}':sorted(v) for k,v in bare_ids.items() if len(v)>1}
    report={'status':'PASS' if not errors else 'FAIL','examples':results,'errors':errors,'warnings':warnings,'cross_namespace_bare_id_reuse':cross_namespace,'qualified_id_count':len(global_ids),'interpretation':'Research validation only; not schema or runtime qualification.'}
    if args.report: args.report.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))
    return 1 if errors else 0
if __name__=='__main__': raise SystemExit(main())
