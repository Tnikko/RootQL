"""Patch-driven verification with separate internal triage and independent truth."""
from collections import Counter
import hashlib
import json
import random
import re
import subprocess
import zipfile
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.evidence import classify_native_fault_property, fault_properties_compatible
from varyroot_v2.core.languages import get_language_profile
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.sandbox import compile_sanitizer, run_isolated, symbolize_sanitizer_log
from varyroot_v2.core.schemas import validate_patch_driven_calibration_bundle

_SKIP_PARTS={'test','tests','fuzz','example','examples','bench','deps','third-party','external'}
_VERDICTS={'likely_tp','likely_fp','uncertain'}
_CONFIDENCES={'high','medium','low'}
_TRUTH={'confirmed_true_positive','confirmed_false_positive','inconclusive'}


def _safe_rel(value):
    if not isinstance(value,str) or not value or '\\' in value:
        raise ValueError('unsafe_source_path')
    path=PurePosixPath(value)
    if path.is_absolute() or any(part in ('','..') for part in value.split('/')):
        raise ValueError('unsafe_source_path')
    return path.as_posix()


def _mask(source):
    out=list(source); mode='code'; i=0
    while i<len(source):
        char=source[i]; nxt=source[i+1] if i+1<len(source) else ''
        if mode=='code':
            if char=='/' and nxt in ('/','*'):
                mode='line' if nxt=='/' else 'block'; out[i]=out[i+1]=' '; i+=2; continue
            if char in ('"',"'"):
                mode=char; out[i]=' '
        elif mode=='line':
            if char=='\n': mode='code'
            else: out[i]=' '
        elif mode=='block':
            if char=='*' and nxt=='/':
                out[i]=out[i+1]=' '; i+=2; mode='code'; continue
            if char!='\n': out[i]=' '
        else:
            if char=='\\' and nxt:
                out[i]=' '
                if nxt!='\n': out[i+1]=' '
                i+=2; continue
            if char==mode: mode='code'
            if char!='\n': out[i]=' '
        i+=1
    return ''.join(out)


def _function_span(source,function,alert_lines):
    masked=_mask(source); lines=source.splitlines(); clean=masked.splitlines()
    name=function.split('(',1)[0].split('::')[-1].strip()
    pattern=re.compile(r'\b'+re.escape(name)+r'\s*\(')
    stack=[]; spans=[]
    for i,char in enumerate(masked):
        if char=='{':
            previous=max(masked.rfind(token,0,i) for token in '{};')
            stack.append((i,bool(pattern.search(masked[previous+1:i]))))
        elif char=='}' and stack:
            opening,target=stack.pop()
            if target:
                spans.append((source.count('\n',0,opening)+1,source.count('\n',0,i)+1))
    first=min(alert_lines)
    matches=[(a,b) for a,b in spans if a<=first<=b]
    if not matches: raise ValueError('target_function_not_found')
    opening,closing=min(matches,key=lambda pair:pair[1]-pair[0])
    if any(line<opening or line>closing for line in alert_lines):
        raise ValueError('alert_outside_function')
    signature=next((i for i in range(opening-1,max(-1,opening-8),-1) if pattern.search(clean[i])),opening-1)+1
    start=signature
    for i in range(signature-2,max(-1,signature-7),-1):
        text=clean[i].strip()
        if not text or text.startswith('#') or text.endswith((';','{','}')): break
        start=i+1
    return start,closing,lines


def _context(source,function,alert_lines):
    start,end,lines=_function_span(source,function,alert_lines)
    full='\n'.join(lines[start-1:end])+'\n' if end-start+1<=200 else None
    if full is None:
        shown=list(range(start,min(start+6,end+1)))
        shown+=list(range(max(start,min(alert_lines)-40),min(end,max(alert_lines)+30)+1))
        shown=sorted(set(shown))
    else:
        shown=list(range(start,end+1))
    annotated=[]; previous=None
    for number in shown:
        if previous is not None and number>previous+1: annotated.append('...')
        annotated.append(('>>> ' if number in alert_lines else '    ')+f'{number} | {lines[number-1]}')
        previous=number
    return {'fn_start_line':start,'fn_end_line':end,'full_function_source':full,
            'annotated_excerpt':'\n'.join(annotated),
            'excerpt_start_line':shown[0],'excerpt_end_line':shown[-1]}


def load_patch_driven_candidates(findings_path,*,source_root=None,db_dir=None,
                                 pack_keys=None,include_tests=False,max_candidates=None):
    if (source_root is None)==(db_dir is None): raise ValueError('require_exactly_one_source')
    if max_candidates is not None and (type(max_candidates) is not int or max_candidates<1):
        raise ValueError('invalid_max_candidates')
    payload=json.loads(Path(findings_path).read_text(encoding='utf-8'))
    if not isinstance(payload,dict) or not isinstance(payload.get('findings'),list):
        raise ValueError('invalid_findings')
    selected=set(pack_keys) if pack_keys is not None else None
    grouped={}
    for row in payload['findings']:
        if not isinstance(row,dict) or any(key not in row for key in ('pack_key','path','function','sl')):
            raise ValueError('invalid_finding')
        pack_key=row['pack_key']; rel=_safe_rel(row['path']); function=row['function']; sl=row['sl']
        if not isinstance(pack_key,str) or not pack_key or not isinstance(function,str) or not function or type(sl) is not int or sl<1:
            raise ValueError('invalid_finding')
        if selected is not None and pack_key not in selected: continue
        if not include_tests and {part.lower() for part in PurePosixPath(rel).parts}&_SKIP_PARTS: continue
        grouped.setdefault((pack_key,rel,function),[]).append(row)
    ordered=sorted(grouped.items(),key=lambda item:(item[0][0],item[0][1],min(r['sl'] for r in item[1]),item[0][2]))
    if max_candidates is not None: ordered=ordered[:max_candidates]
    root=Path(source_root).resolve(strict=True) if source_root is not None else None
    if root is not None and (not root.is_dir() or Path(source_root).is_symlink()):
        raise ValueError('unsafe_source_path')
    archive=zipfile.ZipFile(Path(db_dir)/'src.zip') if db_dir is not None else None
    result=[]
    try:
        for (pack_key,rel,function),alerts in ordered:
            provenance={}
            for field in ('calibration_bundle_sha256','s_star_winner_sha256'):
                values={row.get(field) for row in alerts}
                if len(values)>1: raise ValueError('inconsistent_finding_provenance')
                provenance[field]=next(iter(values)) or None
            if root is not None:
                target=root
                for segment in PurePosixPath(rel).parts:
                    target=target/segment
                    if target.is_symlink(): raise ValueError('unsafe_source_path')
                target=target.resolve()
                if not target.is_relative_to(root) or not target.is_file():
                    raise ValueError('unsafe_source_path')
                source=target.read_text(encoding='utf-8',errors='replace')
            else:
                matches=[name for name in archive.namelist() if name==rel or name.endswith('/'+rel)]
                matches=[name for name in matches if _safe_rel(name.rstrip('/'))==name.rstrip('/')]
                if len(matches)!=1: raise ValueError('ambiguous_or_missing_source')
                source=archive.read(matches[0]).decode('utf-8',errors='replace')
            lines=sorted({row['sl'] for row in alerts})
            first=alerts[0]
            result.append({'pack_key':pack_key,'rule_group':first.get('rule_group') or pack_key,
                           'seed_id':first.get('seed_id'),
                           'native_fault_property':first.get('native_fault_property'),
                           'language':first.get('language'),'std':first.get('std'),
                           **provenance,'path':rel,'function':function,'alerts':alerts,'alert_lines':lines,
                           **_context(source,function,lines)})
    finally:
        if archive is not None: archive.close()
    return result


def _validate_triage(value,candidate):
    if not isinstance(value,dict): raise ValueError('triage_not_object')
    if value.get('verdict') not in _VERDICTS: raise ValueError('invalid_verdict')
    if value.get('confidence') not in _CONFIDENCES: raise ValueError('invalid_confidence')
    category=value.get('fp_category')
    if not isinstance(category,str) or value['verdict']!='likely_tp' and not category.strip():
        raise ValueError('invalid_fp_category')
    evidence=value.get('evidence_lines')
    if (not isinstance(evidence,list) or not evidence or
        any(type(n) is not int or not candidate['excerpt_start_line']<=n<=candidate['excerpt_end_line'] for n in evidence)):
        raise ValueError('invalid_evidence_lines')
    if not isinstance(value.get('mechanism'),str) or not value['mechanism'].strip():
        raise ValueError('invalid_mechanism')
    if not isinstance(value.get('suggested_fix'),str) or value['verdict']=='likely_tp' and not value['suggested_fix'].strip():
        raise ValueError('invalid_suggested_fix')
    return {key:value[key] for key in ('verdict','confidence','fp_category','evidence_lines','mechanism','suggested_fix')}


def triage_candidate_with_s_star(candidate,client,*,s_star=None,max_tokens=12288):
    hypothesis=s_star or {}
    prompt=('Assess this static-analysis candidate using the stated boundary only. Return JSON with '
            'verdict (likely_tp/likely_fp/uncertain), confidence (high/medium/low), fp_category, '
            'evidence_lines, mechanism and suggested_fix. Do not claim independent truth or runtime evidence. '
            'Boundary scope='+str(hypothesis.get('scope','unspecified'))+
            '; clauses='+json.dumps(hypothesis.get('clauses',[]),ensure_ascii=False)+
            '; native_fault_property='+str(candidate.get('native_fault_property'))+
            '; source excerpt:\n'+candidate['annotated_excerpt'])
    error=''
    for attempt in range(2):
        try:
            answer=client.ask([{'role':'system','content':'Return one JSON object.'},
                               {'role':'user','content':prompt+('\nPrevious error: '+error if error else '')}],
                              max_tokens=max_tokens,
                              reasoning_effort='low' if error=='truncated_llm_response' else 'high')
            return {**_validate_triage(answer,candidate),'triage_role':'internal_s_star_triage_only'}
        except BudgetCapReached: raise
        except ValueError as exc: error=str(exc)
    return {'verdict':'uncertain','confidence':'low','fp_category':'other',
            'evidence_lines':candidate['alert_lines'],
            'mechanism':'Triage response failed schema validation.','suggested_fix':'',
            'triage_error':error,'triage_role':'internal_s_star_triage_only'}


def _validate_stub(value,target):
    if (not isinstance(value,dict) or not isinstance(value.get('prefix'),str) or
        not isinstance(value.get('driver'),str) or not isinstance(value.get('args'),list) or
        any(not isinstance(arg,str) for arg in value['args'])):
        raise ValueError('invalid_stub_schema')
    name=target.split('(',1)[0].split('::')[-1]
    if re.search(r'^\s*#\s*define\s+'+re.escape(name)+r'\b',value['prefix'],re.M):
        raise ValueError('target_macro_redefinition')
    depth=0
    for directive in re.findall(r'^\s*#\s*(if|ifdef|ifndef|endif)\b',value['prefix'],re.M):
        depth+=-1 if directive=='endif' else 1
        if depth<0: raise ValueError('unbalanced_conditionals')
    if depth: raise ValueError('unbalanced_conditionals')
    return value


def confirm_dynamic_aligned(candidate,triage,client,*,language=None,std=None,
                            native_fault_property=None,sanitizer_flags=None,
                            reproducer_dir=None,max_tokens=16384,max_attempts=2):
    if triage['verdict']!='likely_tp': raise ValueError('dynamic_requires_likely_tp')
    function=candidate.get('full_function_source')
    base={'confirmed_real_defect':False,'confirmed_same_root_cause':False,
          'matched_alert_lines':[],'orig_crash_line':None,'crash_kind':None,'reproducer_path':None}
    if function is None:
        return {'final_verdict':'likely_tp_static','dynamic_status':'skipped_function_too_large',**base}
    lang=language or candidate.get('language') or 'c'
    standard=std or candidate.get('std') or ('c++17' if lang=='c++' else 'c11')
    profile=get_language_profile(lang,standard)
    flags=tuple(sanitizer_flags) if sanitizer_flags is not None else profile.default_sanitizer_flags
    target=candidate['function'].split('(',1)[0]
    prompt=('Construct a minimal offline sanitizer reproducer. Return JSON with prefix (includes, '
            'types and helpers), driver (main after the target) and args (string list). '
            'The target function is inserted verbatim. Do not copy or rename it. '
            'Make the failure occur in the target function. Target='+target+
            '\nFunction source:\n'+function+'\nStatic evidence: '+triage['mechanism'])
    last={'final_verdict':'unconfirmed_dynamic','dynamic_status':'not_reproduced',**base}
    feedback=''; effort='high'
    TMP_ROOT.mkdir(exist_ok=True)
    for _ in range(max_attempts):
        try:
            stub=_validate_stub(client.ask([{'role':'system','content':'Return one JSON object.'},
                {'role':'user','content':prompt+feedback}],max_tokens=max_tokens,
                reasoning_effort=effort),target)
        except BudgetCapReached: raise
        except ValueError as exc:
            last={'final_verdict':'unconfirmed_dynamic','dynamic_status':'invalid_stub',
                  'dynamic_error':str(exc),**base}
            effort='low' if str(exc)=='truncated_llm_response' else 'high'
            feedback='\nPrevious stub failed validation: '+str(exc)
            continue
        effort='high'
        prefix=stub['prefix'].rstrip(); driver=stub['driver'].rstrip()
        leading=prefix+'\n' if prefix else ''
        assembled=leading+function.rstrip()+'\n'+driver+'\n'
        assembled_fn_start=leading.count('\n')+1
        assembled_fn_end=assembled_fn_start+len(function.rstrip().splitlines())-1
        with TemporaryDirectory(dir=TMP_ROOT) as directory:
            directory=Path(directory)
            source=directory/('reproducer.cpp' if profile.language=='c++' else 'reproducer.c')
            source.write_text(assembled,encoding='utf-8',newline='\n')
            binary=directory/'reproducer.bin'
            try:
                compile_sanitizer(source,binary,language=profile.language,std=profile.std,
                                  sanitizer_flags=flags)
            except RuntimeError as exc:
                last={'final_verdict':'unconfirmed_dynamic','dynamic_status':'compile_failed',
                      'dynamic_error':str(exc)[-1500:],**base}
                feedback='\nPrevious stub failed to compile: '+str(exc)[-1000:]
                continue
            try:
                run=run_isolated(binary,stub['args'],timeout=30)
            except subprocess.TimeoutExpired:
                last={'final_verdict':'unconfirmed_dynamic','dynamic_status':'runtime_timeout',**base}
                feedback='\nPrevious run timed out. Keep the driver finite.'
                continue
            log=run.stderr+'\n'+run.stdout
            crash=symbolize_sanitizer_log(log,binary,target_fn_span=(assembled_fn_start,assembled_fn_end,target))
            kind=crash['crash_kind']; crash_line=crash['crash_line']
            in_target=(target in crash['crash_function'] or
                       crash_line is not None and assembled_fn_start<=crash_line<=assembled_fn_end)
            if run.returncode!=0 and kind and kind.startswith(('asan:','ubsan:')) and in_target:
                orig_line=(candidate['fn_start_line']+crash_line-assembled_fn_start
                           if crash_line is not None and assembled_fn_start<=crash_line<=assembled_fn_end
                           and candidate.get('fn_start_line') is not None else None)
                matched=[line for line in candidate['alert_lines'] if orig_line is not None and abs(orig_line-line)<=1]
                expected=native_fault_property if native_fault_property is not None else candidate.get('native_fault_property')
                actual=classify_native_fault_property(kind+'\n'+log)
                aligned=bool(matched and expected and fault_properties_compatible(expected,actual))
                repro_path=None
                if reproducer_dir is not None:
                    destination=Path(reproducer_dir); destination.mkdir(parents=True,exist_ok=True)
                    repro_path=destination/source.name
                    repro_path.write_text(assembled,encoding='utf-8',newline='\n')
                return {'final_verdict':'confirmed_same_root_cause_dynamic' if aligned else 'confirmed_incidental_defect_dynamic',
                        'dynamic_status':'confirmed','confirmed_real_defect':True,
                        'confirmed_same_root_cause':aligned,
                        'matched_alert_lines':matched if aligned else [],
                        'orig_crash_line':orig_line,'crash_kind':kind,
                        'crash_property':actual,'reproducer_path':str(repro_path) if repro_path else None}
            status=('clean_exit' if run.returncode==0 and not kind else
                    'crash_outside_target' if kind else 'nonzero_no_sanitizer')
            last={'final_verdict':'unconfirmed_dynamic','dynamic_status':status,**base}
            feedback='\nPrevious run was '+status+'. Make the failure occur in the target function.'
    return last


def _validate_s_star(s_star):
    if (not isinstance(s_star,dict) or not isinstance(s_star.get('scope'),str)
        or not s_star['scope'].strip() or not isinstance(s_star.get('clauses'),list)
        or not s_star['clauses'] or any(not isinstance(clause,dict)
            or not isinstance(clause.get('clause_id'),str) or not clause['clause_id'].strip()
            or not isinstance(clause.get('text'),str) or not clause['text'].strip()
            for clause in s_star['clauses'])):
        raise ValueError('missing_or_empty_s_star')
    return s_star


def _load_s_star_by_pack_with_sha(calibration_bundles,candidates):
    bound={}; sha_by_pack={}; sanitizer_flags_by_pack={}
    for entry in calibration_bundles:
        key,path=(entry.split('=',1) if '=' in entry and
                  re.fullmatch(r'[a-z0-9_-]+',entry.split('=',1)[0]) else (None,entry))
        raw=Path(path).read_bytes()
        bundle_sha=hashlib.sha256(raw).hexdigest()
        bundle=json.loads(raw.decode('utf-8'))
        validate_patch_driven_calibration_bundle(bundle)
        s_star=_validate_s_star(bundle['static_proofs_and_split'].get('s_star'))
        flags=list((bundle.get('observation_environment') or {}).get('sanitizer_flags') or []) or None
        keys=[key] if key is not None else sorted({row['pack_key'] for row in candidates
                                                   if row.get('seed_id')==bundle['seed_id']})
        if candidates and (not keys or not any(row['pack_key'] in keys for row in candidates)):
            raise ValueError('calibration_bundle_pack_key_mismatch')
        for pack_key in keys:
            if pack_key in sanitizer_flags_by_pack and sanitizer_flags_by_pack[pack_key]!=flags:
                raise ValueError('calibration_bundle_pack_key_mismatch')
            for candidate in candidates:
                if candidate['pack_key']!=pack_key: continue
                if (candidate.get('calibration_bundle_sha256') and
                    candidate['calibration_bundle_sha256']!=bundle_sha):
                    raise ValueError('calibration_bundle_provenance_mismatch')
                if (candidate.get('s_star_winner_sha256') and
                    candidate['s_star_winner_sha256']!=s_star.get('winner_sha256')):
                    raise ValueError('calibration_bundle_provenance_mismatch')
            if pack_key in bound and (
                json.dumps(bound[pack_key],sort_keys=True,separators=(',',':'))!=
                    json.dumps(s_star,sort_keys=True,separators=(',',':')) or
                sha_by_pack[pack_key]!=bundle_sha):
                raise ValueError('calibration_bundle_pack_key_mismatch')
            bound[pack_key]=s_star
            sha_by_pack[pack_key]=bundle_sha
            sanitizer_flags_by_pack[pack_key]=flags
    return bound,sha_by_pack,sanitizer_flags_by_pack


def load_s_star_by_pack(calibration_bundles,candidates):
    return _load_s_star_by_pack_with_sha(calibration_bundles,candidates)[0]


def run_patch_driven_verify(findings_path,out_dir,client,*,calibration_bundles=None,s_star_by_pack=None,
                            language=None,std=None,sanitizer_flags=None,source_root=None,
                            db_dir=None,pack_keys=None,include_tests=False,
                            max_candidates=None,dynamic=False):
    candidates=load_patch_driven_candidates(findings_path,source_root=source_root,db_dir=db_dir,
        pack_keys=pack_keys,include_tests=include_tests,max_candidates=max_candidates)
    bound=dict(s_star_by_pack or {})
    sha_by_pack={}; sanitizer_flags_by_pack={}
    if calibration_bundles is not None:
        loaded,sha_by_pack,sanitizer_flags_by_pack=_load_s_star_by_pack_with_sha(calibration_bundles,candidates)
        for pack_key,s_star in loaded.items():
            if pack_key in bound and json.dumps(bound[pack_key],sort_keys=True,separators=(',',':'))!=json.dumps(s_star,sort_keys=True,separators=(',',':')):
                raise ValueError('calibration_bundle_pack_key_mismatch')
            bound[pack_key]=s_star
    if calibration_bundles is not None or s_star_by_pack is not None:
        for candidate in candidates:
            pack_key=candidate['pack_key']
            if pack_key not in bound: raise ValueError('missing_s_star_for_pack:'+pack_key)
            s_star=_validate_s_star(bound[pack_key])
            if (candidate.get('s_star_winner_sha256') and
                candidate['s_star_winner_sha256']!=s_star.get('winner_sha256')):
                raise ValueError('calibration_bundle_provenance_mismatch')
    out=Path(out_dir); out.mkdir(parents=True,exist_ok=True)
    results=[]; stopped=False
    for index,candidate in enumerate(candidates):
        base={key:candidate[key] for key in ('pack_key','rule_group','seed_id','native_fault_property',
                                             'language','std','path','function','alert_lines','alerts')}
        s_star=bound.get(candidate['pack_key'])
        bound_bundle_sha=sha_by_pack.get(candidate['pack_key'])
        bundle_verified=bool(candidate.get('calibration_bundle_sha256') and bound_bundle_sha)
        winner_verified=bool(candidate.get('s_star_winner_sha256') and s_star and s_star.get('winner_sha256'))
        provenance_status=('unbound' if s_star is None else
            'bundle_and_winner_verified' if bundle_verified and winner_verified else
            'bundle_only_verified' if bundle_verified else
            'winner_only_verified' if winner_verified else 'unverified_missing_provenance')
        base.update({'s_star_bound':s_star is not None,
                     's_star_winner_sha256':s_star.get('winner_sha256') if s_star else None,
                     'calibration_bundle_sha256':bound_bundle_sha,
                     's_star_provenance_status':provenance_status})
        if stopped:
            results.append({**base,'final_verdict':'skipped_budget','confirmed_real_defect':False,
                            'confirmed_same_root_cause':False,'matched_alert_lines':[],'orig_crash_line':None})
            continue
        triage=None
        try:
            triage=triage_candidate_with_s_star(candidate,client,
                s_star=s_star)
            if triage['verdict']=='likely_tp' and dynamic:
                effective_flags=(sanitizer_flags if sanitizer_flags is not None else
                                 sanitizer_flags_by_pack.get(candidate['pack_key']))
                outcome=confirm_dynamic_aligned(candidate,triage,client,language=language,std=std,
                    sanitizer_flags=effective_flags,reproducer_dir=out/'reproducers'/f'{index:03d}')
            elif triage['verdict']=='likely_tp':
                outcome={'final_verdict':'likely_tp_static','dynamic_status':'disabled',
                         'confirmed_real_defect':False,'confirmed_same_root_cause':False,
                         'matched_alert_lines':[],'orig_crash_line':None}
            else:
                outcome={'final_verdict':triage['verdict'],'dynamic_status':'not_requested',
                         'confirmed_real_defect':False,'confirmed_same_root_cause':False,
                         'matched_alert_lines':[],'orig_crash_line':None}
            results.append({**base,'triage':triage,**outcome})
        except BudgetCapReached:
            stopped=True
            results.append({**base,**({'triage':triage} if triage is not None else {}),
                            'final_verdict':'skipped_budget','confirmed_real_defect':False,
                            'confirmed_same_root_cause':False,'matched_alert_lines':[],
                            'orig_crash_line':None})
    triage_counts=Counter(item['triage']['verdict'] for item in results if 'triage' in item)
    dynamic_counts=Counter(item['final_verdict'] for item in results)
    report={'status':'budget_exhausted' if stopped else 'complete',
            'dynamic_enabled':bool(dynamic),'total_candidates':len(candidates),
            'internal_s_star_triage_distribution':{'not_ground_truth':True,
                **{name:triage_counts[name] for name in sorted(_VERDICTS)}},
            'dynamic_ground_truth_summary':{
                'confirmed_real_defect':sum(item['confirmed_real_defect'] for item in results),
                'confirmed_same_root_cause':sum(item['confirmed_same_root_cause'] for item in results),
                'confirmed_incidental_defect':dynamic_counts['confirmed_incidental_defect_dynamic'],
                'unconfirmed_dynamic':dynamic_counts['unconfirmed_dynamic']},
            'counts_by_verdict':dict(sorted(dynamic_counts.items())),
            'llm_calls':getattr(client,'calls',0),'usd':getattr(client,'spent',0.0),
            'results':results}
    json_path=out/'verified_findings.json'; sarif_path=out/'verified_findings.sarif'; md_path=out/'verification_summary.md'
    json_path.write_text(json.dumps(report,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    included=[item for item in results if item['final_verdict'] in
              ('likely_tp_static','confirmed_same_root_cause_dynamic','confirmed_incidental_defect_dynamic')]
    entries=[]
    for item in included:
        for alert in item['alerts']:
            line=alert['sl']; matched=item['confirmed_same_root_cause'] and line in item['matched_alert_lines']
            entries.append({'ruleId':item['rule_group']+'/'+alert.get('slot','alert'),
                'level':'error' if matched else 'warning',
                'message':{'text':item.get('triage',{}).get('mechanism','')},
                'locations':[{'physicalLocation':{'artifactLocation':{'uri':item['path']},
                    'region':{'startLine':line,'startColumn':alert.get('sc',1),
                              'endLine':alert.get('el',line),'endColumn':alert.get('ec',alert.get('sc',1))}}}],
                'properties':{'final_verdict':item['final_verdict'],
                              'confirmed_real_defect':item['confirmed_real_defect'],
                              'confirmed_same_root_cause':item['confirmed_same_root_cause'],
                              'matched_dynamic_line':item['orig_crash_line'] if matched else None}})
    rules=sorted({entry['ruleId'] for entry in entries})
    sarif={'$schema':'https://json.schemastore.org/sarif-2.1.0.json','version':'2.1.0',
           'runs':[{'tool':{'driver':{'name':'RootQL Stage E',
                   'rules':[{'id':rule} for rule in rules]}},'results':entries}]}
    sarif_path.write_text(json.dumps(sarif,ensure_ascii=False,sort_keys=True,indent=2)+'\n')
    lines=['# Patch-driven verification summary','',f"Status: {report['status']}",
           f"Candidates: {len(candidates)}; LLM calls: {report['llm_calls']}; USD: {report['usd']:.9f}",'',
           '| Verdict | Rule group | Location | Function | Evidence |','|---|---|---|---|---|']
    for item in results:
        evidence=item.get('triage',{}).get('mechanism','').replace('|','\\|').replace('\n',' ')
        lines.append(f"| {item['final_verdict']} | {item['rule_group']} | {item['path']}:{min(item['alert_lines'])} | {item['function']} | {evidence} |")
    md_path.write_text('\n'.join(lines)+'\n')
    return {**report,'outputs':{'json':str(json_path),'sarif':str(sarif_path),'summary':str(md_path)}}


def select_track_b_audit_sample(items,*,max_per_pack=30,seed=20261217):
    grouped={}
    for item in items: grouped.setdefault(item['pack_key'],[]).append(item)
    selected=[]; by_pack={}
    for pack_key,group in sorted(grouped.items()):
        ordered=sorted(group,key=lambda item:(item['pack_key'],item['path'],
                       min(item['alert_lines']) if 'alert_lines' in item else item.get('sl',0),
                       item.get('function','')))
        exhaustive=len(ordered)<=max_per_pack
        sample=ordered if exhaustive else random.Random(seed).sample(ordered,max_per_pack)
        selected.extend(sample)
        by_pack[pack_key]={'total':len(ordered),'sampled':len(sample),'exhaustive':exhaustive}
    return {'sampling_seed':seed,'max_per_pack':max_per_pack,
            'total_alerts':len(items),'sampled_count':len(selected),
            'sampled_items':selected,'by_pack':by_pack}


def summarize_independent_evaluation(records):
    columns={key:Counter() for key in ('real_defect','same_root_cause')}
    for record in records:
        real=record.get('real_defect_verdict'); root=record.get('same_root_cause_verdict')
        if real not in _TRUTH or root not in _TRUTH: raise ValueError('invalid_ground_truth_verdict')
        if root=='confirmed_true_positive' and real!='confirmed_true_positive':
            raise ValueError('inconsistent_ground_truth_verdict')
        columns['real_defect'][real]+=1; columns['same_root_cause'][root]+=1
    summary={}
    for name,counts in columns.items():
        total=sum(counts.values()); tp=counts['confirmed_true_positive']; fp=counts['confirmed_false_positive']
        inc=counts['inconclusive']; decided=tp+fp
        summary[name]={'total':total,'tp':tp,'fp':fp,'inconclusive':inc,'decided':decided,
                       'ground_truth_coverage':decided/total if total else None,
                       'conditional_precision':tp/decided if decided else None,
                       'full_denominator_precision_interval':[tp/total,(tp+inc)/total] if total else None}
    return summary
