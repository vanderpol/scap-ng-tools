import sys,json,hashlib,subprocess,time,shutil,tempfile,os
from pathlib import Path
sys.path.insert(0,'/home/u1239716047117002/Documents/ChatGPT/scap-ng-ri/tools')
import run_issue94_definition_batch as adapter
root=Path('/home/u1239716047117002/Downloads/SCAP-Self-Assertion-1.0.0'); base=root/'SCAP_1.4/OVAL_Test_Content'
conv=Path('/tmp/scapng-selfassertion-full-93b3705'); out=Path('/tmp/scapng-selfassertion-full-93b3705-run'); out.mkdir(parents=True,exist_ok=False)
source_commit='d91e6ba33841e3202dc27d3e0d469a7abd939b16'; converter_commit='f04277e3f8f7d4524011a80df6b66cf8ecb49420'; ri_root=Path('/home/u1239716047117002/Documents/ChatGPT/scap-ng-ri'); binary='/tmp/ri-variable-repro-bin'; digest='56d6e0ace6032a505bdcf61f9140436a1f480d696f7441237c2864ada4ade7d6'
def stable(prefix,source,suffix):
 slug=''.join((c if c.isalnum() and c.isascii() else '-') for c in source.lower())
 while '--' in slug: slug=slug.replace('--','-')
 slug=slug.strip('-') or 'source'; short=hashlib.sha256(source.encode()).hexdigest()[:8]; x=f'{prefix}-{slug}-{short}{suffix}'.strip('-'); return x if len(x)<=64 else f'{prefix}-{short}{suffix}'.strip('-')
def sha(p): return hashlib.sha256(p.read_bytes()).hexdigest()
def held_ids(r):
 import re
 return {m.group(1) for h in r.get('holds',[]) if (m:=re.match(r'(.*?:def:\d+):',h))}
run=json.load(open(conv/'run.json')); rows=[]
for r in run['results']:
 rel=Path(r['input']).relative_to(base); family=rel.parts[0]
 if family not in {'agnostic','linux','unix'}: continue
 p=base/rel; source_sha=sha(p); held=held_ids(r)
 import xml.etree.ElementTree as ET
 xr=ET.parse(p).getroot()
 for d in xr.iter():
  did=d.get('id')
  if d.tag.rsplit('}',1)[-1]=='definition' and did and did not in held:
   benchmark=stable('oval-source',source_sha,'-benchmark'); aid=stable('assessment',benchmark+'\0'+did,'-assessment')
   files=list((conv/'sources'/source_sha[:16]/'native').glob('assessment-*.json'))
   matches=[]
   for f in files:
    try:
     if json.loads(f.read_text()).get('assessment',{}).get('id')==aid: matches.append(f)
    except: pass
   rows.append({'definition_id':did,'source_xml':str(rel),'source_xml_sha256':source_sha,'family':family,'assessment_id':aid,'assessment_file':str(matches[0]) if len(matches)==1 else None,'matches':len(matches)})
print('rows',len(rows),'unmatched',sum(x['matches']!=1 for x in rows))
if any(x['matches']!=1 for x in rows): print([x for x in rows if x['matches']!=1][:5]); raise SystemExit(1)
ledger=[]; started=time.monotonic(); cases=out/'cases'; cases.mkdir()
for i,row in enumerate(rows,1):
 base_row={k:row[k] for k in ('definition_id','source_xml','source_xml_sha256','family')}; base_row['independent_oval_outcome']=None
 pkg=Path(tempfile.mkdtemp(prefix='pkg-',dir=str(out))); execout=cases/(row['definition_id'].replace(':','_')+'-'+row['source_xml_sha256'][:12])
 try:
  assessment=json.loads(Path(row['assessment_file']).read_text()); adapter.package(assessment,pkg)
  cmd=[binary,'--allow-unsigned','--run-without-root','--package',str(pkg),'--output-dir',str(execout),'--profile','all','--report','none','--progress','off','--target','local-linux','--snapshot','issue94-definition-'+row['definition_id']]
  runp=subprocess.run(cmd,cwd=ri_root,text=True,capture_output=True,timeout=120)
  execout.mkdir(parents=True,exist_ok=True); (execout/'execution.txt').write_text(runp.stdout); (execout/'execution.stderr.txt').write_text(runp.stderr)
  results=[p for p in execout.glob('*-result.json') if p.name not in {'scan-result.json','benchmark-result.json'}]
  if runp.returncode!=0 or len(results)!=1:
   base_row.update(status='runtime_result_invalid',reason='RI exit %d: %s'%(runp.returncode,runp.stderr.strip()[:800]));
  else:
   result=json.loads(results[0].read_text()); inner=result['assessment_result']; outc=inner.get('outcome'); status={'true':'executed_true','false':'executed_false','unknown':'executed_unknown','error':'executed_error'}.get(outc,'executed_unknown'); shutil.copy2(results[0],execout/'assessment-result.json'); base_row.update(status=status,assessment_outcome=outc,tests_emitted=len(inner.get('tests',[])),diagnostics=[x.get('code') for x in inner.get('diagnostics',[]) if isinstance(x,dict)],artifact=str(execout.relative_to(out)))
 except Exception as e: base_row.update(status='runner_error',reason=repr(e))
 finally: shutil.rmtree(pkg,ignore_errors=True)
 ledger.append(base_row)
 if i%10==0: print(i,'/',len(rows),dict((s,sum(x['status']==s for x in ledger)) for s in sorted({x['status'] for x in ledger})),flush=True)
(out/'ledger.jsonl').write_text(''.join(json.dumps(x,sort_keys=True,separators=(',',':'))+'\n' for x in ledger))
identity={'format':'scap-ng-tools/oval-self-assertion-definition-runtime-smoke/1','source_commit':source_commit,'converter_commit':'93b3705','schema_commit':'2d983fcbd7b2367d567ca8ccc689a378d08905e4','schema_family_sha256':digest,'ri_commit':'83052f32c03bfb69fe0f1429e18068e402565187+diagnostic-title-patch','binary_sha256':sha(Path(binary)),'unsigned_development_override':True,'definitions':len(rows),'elapsed_seconds':round(time.monotonic()-started,3)}
(out/'run.json').write_text(json.dumps({**identity,'counts':{s:sum(x['status']==s for x in ledger) for s in sorted({x['status'] for x in ledger})},'ledger_sha256':sha(out/'ledger.jsonl')},indent=2)+'\n')
print(json.dumps(json.loads((out/'run.json').read_text()),sort_keys=True))
