#!/usr/bin/env python3
import argparse,json,glob,hashlib,zipfile,re
from pathlib import Path

def load_result(root):
 p=next(Path(root).rglob('benchmark-result.json'))
 d=json.loads(p.read_text())
 assess={}
 for q in Path(root).rglob('*-assessment-result.json'):
  try: x=json.loads(q.read_text()); aid=x['assessment_result']['assessment']['id']; assess[aid]=x['assessment_result']
  except Exception: pass
 return d,assess,p

def scan_collection_summary(path):
    """Read the RI scheduler collection summary without collapsing its scope.

    Current RI logs are JSONL and expose scheduler counts as
    ``code=collection_summary`` with ``counts.completed`` and ``counts.empty``.
    Older wrappers emitted a human-readable ``COLLECTION SUMMARY`` line.  Keep
    both readers because these are different observability boundaries; never
    relabel scheduler totals as the wrapper's rule-scoped collection count.
    """
    if not path:
        return {'available': False}
    rows = []
    for line in Path(path).read_text(errors='replace').splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get('code') == 'collection_summary':
            counts = event.get('counts')
            if isinstance(counts, dict):
                rows.append(counts)
    if rows:
        counts = rows[-1]
        out = {k: counts[k] for k in (
            'collections', 'items', 'completed', 'empty', 'incomplete',
            'unsupported', 'failed', 'permission_denied', 'cancelled',
            'deadline_exceeded', 'evaluation_truncated') if k in counts}
        out['scope'] = 'ri_scheduler_all_collections'
        out['available'] = True
        return out

    # Compatibility with the pre-JSONL wrapper output.
    text = Path(path).read_text(errors='replace')
    rows = [x for x in text.splitlines() if 'COLLECTION SUMMARY' in x]
    if not rows:
        return {'available': False}
    out = {}
    for k, v in re.findall(r'\b(collections|complete|incomplete|acquisition_failures|diagnostics)=(\d+)', rows[-1]):
        out[k] = int(v)
    out['scope'] = 'legacy_wrapper_summary'
    out['available'] = True
    return out


def _canonical_text(value):
    # Native IDs are intentionally different between converters.  They are
    # already compared through source closure; evidence diagnostics must be
    # compared by semantic payload rather than generated Variable IDs.
    if isinstance(value, str):
        return re.sub(r"\binline:[0-9a-f]{16,}\b", "inline:<generated>", value)
    return value


def _canonical_resource(value):
    """Ignore serializer indentation outside quoted selector/regex values."""
    if not isinstance(value, str):
        return value
    result = []
    quoted = False
    escaped = False
    pending_space = False
    for char in value:
        if quoted:
            result.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            if pending_space and result and result[-1] not in ' {[(=;:,' :
                result.append(' ')
            pending_space = False
            result.append(char)
            quoted = True
        elif char.isspace():
            pending_space = True
        else:
            if pending_space and result and result[-1] not in ' {[(=;:,' and char not in '}])},:;':
                result.append(' ')
            pending_space = False
            result.append(char)
    return _canonical_text(''.join(result).strip())


def evidence_summary(result):
    """Return the source-independent execution/evidence summary for one Assessment."""
    if not result:
        return None

    def diagnostic(diagnostic):
        # Exclude generated IDs and graph links while retaining the diagnostic
        # category, operation, resource, severity and causal message.
        keys = ('capability', 'category', 'code', 'impact', 'message',
                'occurrences', 'operation', 'os_error', 'resource', 'severity')
        return {key: (_canonical_resource(diagnostic.get(key)) if key == 'resource' else _canonical_text(diagnostic.get(key))) for key in keys}

    def test(test):
        return {
            'existence_outcome': test.get('existence_outcome'),
            'item_summary': test.get('item_summary'),
            'items_found': test.get('items_found'),
            'items_observed': test.get('items_observed'),
            'items_satisfying': test.get('items_satisfying'),
            'outcome': test.get('outcome'),
            'per_item_count': len(test.get('item_refs', [])),
        }

    objects = []
    for obj in result.get('objects', []):
        objects.append({
            'capability': obj.get('capability'),
            'item_refs': len(obj.get('item_refs', [])),
            'logical_complete': obj.get('logical_complete'),
            'population_complete': obj.get('population_complete'),
            'status': obj.get('status'),
        })
    objects.sort(key=lambda value: json.dumps(value, sort_keys=True))
    tests = [test(value) for value in result.get('tests', [])]
    tests.sort(key=lambda value: json.dumps(value, sort_keys=True))
    diagnostics = [diagnostic(value) for value in result.get('diagnostics', [])]
    diagnostics.sort(key=lambda value: json.dumps(value, sort_keys=True))
    return {
        'diagnostics': diagnostics,
        'evidence_complete': result.get('evidence_complete'),
        'expression_outcome': result.get('expression_execution', {}).get('outcome'),
        'logical_complete': result.get('logical_complete'),
        'objects': objects,
        'outcome': result.get('outcome'),
        'population_complete': result.get('population_complete'),
        'tests': tests,
    }

def outcome_counts(rows):
 from collections import Counter
 return dict(sorted(Counter(r.get('outcome') for r in rows).items()))

def main():
 ap=argparse.ArgumentParser(); ap.add_argument('--go-results',required=True); ap.add_argument('--py-results',required=True); ap.add_argument('--go-inventory',required=True); ap.add_argument('--py-trace',required=True); ap.add_argument('--go-package-sha',required=True); ap.add_argument('--py-package-sha',required=True); ap.add_argument('--ri-sha',required=True); ap.add_argument('--go-scan-log'); ap.add_argument('--py-scan-log'); ap.add_argument('--output',required=True); args=ap.parse_args()
 go,ga,gp=load_result(args.go_results); py,pa,pp=load_result(args.py_results)
 gi=json.loads(Path(args.go_inventory).read_text()); gr={r['source_rule_id']:r for r in gi['records']}
 pt=json.loads(Path(args.py_trace).read_text()); pr={r['source_rule']:r for r in pt['rules']}
 grow={r['rule_id']:r for r in go['policy']['rules']}; prow={r['rule_id']:r for r in py['policy']['rules']}
 rows=[]; diffs=[]; evidence_differences=[]
 for source in sorted(set(gr)&set(pr)):
  gmap,pmap=gr[source],pr[source]
  gro=grow.get(gmap['native_id']); pro=prow.get(pmap['native_rule'])
  row={'source_rule_id':source,'go_rule_id':gmap.get('native_id'),'python_rule_id':pmap.get('native_rule'),'go_assessment_id':gmap.get('assessment_id'),'python_assessment_id':pmap.get('assessment')}
  checks=[]
  for key in ('applicability','outcome','reason_code'):
   gv=gro.get(key) if gro else None; pv=pro.get(key) if pro else None
   row['go_'+key]=gv; row['python_'+key]=pv; checks.append((key,gv,pv))
  for key in ('mode',):
   gv=gro.get('assessment',{}).get(key) if gro else None; pv=pro.get('assessment',{}).get(key) if pro else None
   row['go_assessment_'+key]=gv; row['python_assessment_'+key]=pv; checks.append(('assessment_'+key,gv,pv))
  for key in ('status','population_complete','evidence_complete'):
   gv=gro.get('collection',{}).get(key) if gro else None; pv=pro.get('collection',{}).get(key) if pro else None
   row['go_collection_'+key]=gv; row['python_collection_'+key]=pv; checks.append(('collection_'+key,gv,pv))
  gaid=gmap.get('assessment_id'); paid=pmap.get('assessment')
  gx=ga.get(gaid,{}); px=pa.get(paid,{})
  def execution(x):
   e=x.get('expression_execution',{}) if x else {}
   return {'outcome':e.get('outcome'),'diagnostics':len(e.get('diagnostics',[])),'executed_tests':sorted(e.get('executed_tests',[]))}
  row['go_assessment_execution']=execution(gx); row['python_assessment_execution']=execution(px)
  go_evidence=evidence_summary(gx); python_evidence=evidence_summary(px)
  row['evidence_equivalent']=go_evidence==python_evidence
  if not row['evidence_equivalent']:
   evidence_differences.append({'source_rule_id':source,'go':go_evidence,'python':python_evidence})
  row['go_assessment_diagnostics']=len(gx.get('diagnostics',[])) if gx else None; row['python_assessment_diagnostics']=len(px.get('diagnostics',[])) if px else None
  # Closure from source traces/inventory.
  gd=set(gmap.get('source_check_ids',[])); pd={x for x in pmap.get('source_checks',[]) for ref in []} # filled below
  # Python source checks are AST; use trace dependency IDs and explicit reference names from nested AST.
  import re
  def refs(v):
   out=set()
   if isinstance(v,list):
    if v and isinstance(v[0],str) and v[0].endswith('check-content-ref'):
     if len(v)>1 and isinstance(v[1],list):
      for pair in v[1]:
       if isinstance(pair,list) and len(pair)==2 and pair[0]=='name': out.add(pair[1])
    for z in v: out|=refs(z)
   elif isinstance(v,dict):
    for z in v.values(): out|=refs(z)
   return out
  pd=set()
  for c in pmap.get('source_checks',[]): pd |= refs(c.get('source'))
  row['source_check_ids_equal']=gd==pd; row['go_source_check_ids']=sorted(gd); row['python_source_check_ids']=sorted(pd)
  gdefs=set(gmap.get('source_definition_ids',[])); pdefs={k for k,v in pmap.get('dependencies',{}).items() if v.get('kind')=='definition'}
  row['source_definition_ids_equal']=gdefs==pdefs; row['go_source_definition_ids']=sorted(gdefs); row['python_source_definition_ids']=sorted(pdefs)
  checks += [('source_checks',gd,pd),('source_definitions',gdefs,pdefs)]
  row['differences']=[k for k,a,b in checks if a!=b]
  row['equivalent']=not row['differences']
  if row['differences']: diffs.append(row)
  rows.append(row)
 missing=sorted((set(gr)|set(pr))-set(gr)&set(pr))
 out={'format':'scap-ng-tools/python-go-runtime-ledger/1','qualification':'root same-RI matched-host comparison; semantic equivalence remains subject to 37 Assessment disposition','inputs':{'go_package_sha256':args.go_package_sha,'python_package_sha256':args.py_package_sha,'ri_binary_sha256':args.ri_sha,'go_result':str(args.go_results),'python_result':str(args.py_results)},'counts':{'source_rules':len(rows),'source_rule_ids_equal':set(gr)==set(pr),'go_outcomes':outcome_counts(list(grow.values())),'python_outcomes':outcome_counts(list(prow.values())),'rule_rows_equivalent':sum(x['equivalent'] for x in rows),'rule_rows_different':len(diffs),'missing_bindings':len(missing),'go_diagnostics':go.get('diagnostics',{}).get('total'),'python_diagnostics':py.get('diagnostics',{}).get('total'),'rule_rows_collection_complete':sum(1 for x in grow.values() if x.get('collection',{}).get('status')=='complete'),'python_rule_rows_collection_complete':sum(1 for x in prow.values() if x.get('collection',{}).get('status')=='complete'),'evidence_summaries_equal':sum(1 for x in rows if x.get('evidence_equivalent')),'evidence_summaries_different':len(evidence_differences),'go_collection_summary':scan_collection_summary(args.go_scan_log),'python_collection_summary':scan_collection_summary(args.py_scan_log)},'rules':rows,'evidence_differences':evidence_differences,'missing_source_rules':missing}
 Path(args.output).write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
 print(json.dumps(out['counts'],indent=2,sort_keys=True))
if __name__=='__main__':main()
