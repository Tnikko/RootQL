"""Family-independent patch-driven Stage C training and pack freezing."""
from copy import deepcopy
from collections import Counter
import hashlib
import inspect
import json
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

from varyroot_v2.core import codeql
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.languages import get_language_profile
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.pack_verify import verify_pack_dir
from varyroot_v2.core.roles import get_role_ql_signature, validate_role_names
from varyroot_v2.core.schemas import validate_patch_driven_calibration_bundle
from varyroot_v2.core.sandbox import dump_ast_json
from .clean_background import (get_clean_background_cases,
                               clean_background_manifest_sha256,
                               check_background_disjoint_from_corpus)


class GateError(ValueError):
    pass


ALLOWED_ABLATION_MODES = frozenset({'full', 'budget_matched_q0', 'no_hypcal', 'no_wneg'})
_FUNC_LINE = re.compile(r'^(?P<storage>(?:static|extern)[ \t]+)?(?!(?:typedef|if|for|while|switch|return)\b)[A-Za-z_]\w*(?:[ \t*]+[A-Za-z_]\w*)*[ \t*]+(?P<name>[A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?P<end>[{;])')


def _localize(sources, records):
    defined = {ident:{m['name'] for line in source.splitlines()
                      if (m:=_FUNC_LINE.match(line)) and m['end']=='{' and
                      m['storage'] is None and m['name']!='main'}
               for ident,source in sources.items()}
    collisions={name for name,count in Counter(name for names in defined.values() for name in names).items() if count>1}
    out={}
    for ident,source in sources.items():
        lines=source.splitlines(keepends=True)
        spans=records[ident]['target_sink_spans']
        for index,line in enumerate(lines):
            match=_FUNC_LINE.match(line)
            if (match and match['name'] in collisions and
                not any(span['begin'][0]<=index+1<=span['end'][0] for span in spans)):
                lines[index]='static '+line
        out[ident]=''.join(lines)
    return out


def _source_path(root, rel):
    path=root/rel
    if (path.is_symlink() or any(p.is_symlink() for p in path.parents if p==root or p.is_relative_to(root))
        or not path.resolve().is_relative_to(root) or not path.is_file()):
        raise ValueError('invalid_source_relpath')
    return path


def _ast_defined_function_names(source_path, *, language, std):
    target_resolved=Path(source_path).resolve()
    base_dir=target_resolved.parent
    tree=dump_ast_json(source_path,language=language,std=std)
    cur_file=[None]
    names=set()

    def visit(node):
        loc=node.get('loc') or {}
        for fname in (loc.get('file'),(loc.get('expansionLoc') or {}).get('file'),
                      (loc.get('spellingLoc') or {}).get('file')):
            if isinstance(fname,str) and fname:
                cur_file[0]=(base_dir/fname).resolve()
                break
        children=node.get('inner',[])
        name=node.get('name')
        if (cur_file[0]==target_resolved and not node.get('isImplicit') and
            node.get('kind') in ('FunctionDecl','CXXMethodDecl') and
            any(child.get('kind')=='CompoundStmt' for child in children) and
            isinstance(name,str) and re.fullmatch(r'[A-Za-z_]\w*',name) and len(name)>=3):
            names.add(name)
        if node.get('kind')!='CompoundStmt':
            for child in children:
                visit(child)

    visit(tree)
    return names


def load_patch_driven_intake(calibration_bundle, work_root, *, allow_provisional_ablation=False):
    bundle_path=Path(calibration_bundle).resolve(strict=True)
    raw=bundle_path.read_bytes()
    bundle=json.loads(raw)
    if bundle.get('family') is not None:
        raise ValueError('family_label_forbidden_in_route2')
    validate_patch_driven_calibration_bundle(bundle)
    status=bundle['inference_status']
    if (status!='calibrated' or not bundle['eligible_for_stage_c_freeze']) and not (allow_provisional_ablation and status=='provisional_survivor'):
        raise ValueError('calibration_not_eligible_for_stage_c:'+status)
    versions=bundle['hypotheses_and_predictions']['versions']
    star=bundle['static_proofs_and_split']['s_star']
    winner=next(v for v in versions if v.get('id')==star['winner_id'])
    if star['scope']!=winner['scope'] or star['clauses']!=winner['clauses']:
        raise ValueError('s_star_winner_mismatch')
    s0=next(v for v in versions if v.get('id')=='S0@v1')
    split=bundle['static_proofs_and_split']['stage_c_split']
    pos,neg=split['w_pos_ids'],split['w_neg_ids']
    if not pos: raise ValueError('empty_w_pos_split')
    if status=='calibrated' and not neg: raise ValueError('empty_w_neg_split')
    records={r['witness_id']:r for r in bundle['witness_records']}
    sources={}; relpaths={}
    profile=get_language_profile(bundle['language'],bundle['std'])
    for ident in pos+neg:
        record=records[ident]
        data=_source_path(bundle_path.parent,record['source_relpath']).read_bytes()
        if hashlib.sha256(data).hexdigest()!=record['source_sha256']:
            raise ValueError('witness_source_hash_mismatch')
        sources[ident]=data.decode('utf-8')
        relpaths[ident]=ident+profile.ext
    work=Path(work_root)
    src=work/'db_train_src'; src.mkdir(parents=True,exist_ok=True)
    localized=_localize(sources,records) if bundle['language']=='c' else sources
    for ident,source in localized.items():
        (src/relpaths[ident]).write_text(source)
    db_train=codeql.create_database(src,list(relpaths.values()),work/'db_train',language=bundle['language'],std=bundle['std'])
    background=get_clean_background_cases(bundle['language'],bundle['std'])
    check_background_disjoint_from_corpus(background,sources)
    bg_src=work/'db_clean_bg_src'; bg_src.mkdir(parents=True,exist_ok=True)
    for case in background:
        (bg_src/case['filename']).write_text(case['source'])
    db_clean_bg=codeql.create_database(bg_src,[case['filename'] for case in background],work/'db_clean_bg',language=bundle['language'],std=bundle['std'])
    forbidden=set(relpaths.values())|{records[ident]['source_relpath'] for ident in pos+neg}
    forbidden.update(Path(records[ident]['source_relpath']).name for ident in pos+neg)
    forbidden.update(records[ident]['target_function'] for ident in pos+neg)
    forbidden.update(case['filename'] for case in background)
    forbidden.update(case['function_name'] for case in background)
    for ident in pos+neg:
        forbidden.update(_ast_defined_function_names(src/relpaths[ident],
            language=bundle['language'],std=bundle['std']))
    return {'bundle':bundle,'language':bundle['language'],'std':bundle['std'],'s0':s0,'s_star':star,
            'by_id':records,'w_pos_ids':pos,'w_neg_ids':neg,'sources':sources,
            'witness_relpath':relpaths,'db_train':db_train,'db_clean_bg':db_clean_bg,
            'background_cases':background,'clean_background_manifest_sha256':clean_background_manifest_sha256(bundle['language'],bundle['std']),
            'forbidden_literals':forbidden,'calibration_bundle_sha256':hashlib.sha256(raw).hexdigest(),
            'provisional_ablation':status=='provisional_survivor'}


_ENTRY = '''import cpp
import generic_{stem}_{track}_lib

private string sourceCallName(Expr source) {{
  result = source.(FunctionCall).getTarget().getName()
  or
  not exists(source.(FunctionCall).getTarget()) and result = ""
}}
private predicate inUnevaluatedContext(Expr e) {{
  exists(Expr anc |
    anc.getAChild*() = e and
    (anc instanceof SizeofOperator or anc instanceof AlignofOperator)
  )
}}
from Expr source, Expr sink, string slotValue, string kindValue
where site(source, sink, slotValue) and
  not inUnevaluatedContext(sink) and
  (kindValue = "alert" and alert(source, sink) or
   kindValue = "gap" and gap(source, sink))
select sink.getFile().getRelativePath() as path,
  sink.getLocation().getStartLine() as sl,
  sink.getLocation().getStartColumn() as sc,
  sink.getLocation().getEndLine() as el,
  sink.getLocation().getEndColumn() as ec,
  kindValue as kind,
  sourceCallName(source) as source_call,
  slotValue as slot,
  count(Expr s | site(s, sink, _)) as multiplicity,
  sink.getEnclosingFunction().getName() as function,
  source.getLocation().getStartLine() as source_sl,
  source.getLocation().getStartColumn() as source_sc,
  source.getLocation().getEndLine() as source_el,
  source.getLocation().getEndColumn() as source_ec
'''


def render_patch_driven_scaffold(out, spec, *, language='c', std=None, stem=None, seed_id=None, probe_specs=()):
    profile=get_language_profile(language,std)
    roles=spec.get('contract_roles',[])
    if not isinstance(roles,(list,tuple)) or len(roles)!=len(set(roles)):
        raise ValueError('invalid_contract_roles')
    roles=tuple(sorted(validate_role_names(roles)))
    if stem is None:
        key=str(seed_id or spec.get('winner_sha256') or spec.get('sha256') or 'patch')
        stem='p'+re.sub(r'[^a-z0-9]','',key.lower())[:8]
    if not isinstance(stem,str) or not re.fullmatch(r'[a-z0-9]+',stem):
        raise ValueError('invalid_pack_stem')
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    (out/'qlpack.yml').write_text(f'name: rootql/patch-{stem}\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: 12.2.0\n')
    contract=f'generic_{stem}_contract.qll'
    (out/contract).write_text('import cpp\n'+''.join(f'predicate {role}({get_role_ql_signature(role)}) {{ none() }}\n' for role in roles))
    for track in ('q0','qstar'):
        (out/f'generic_{stem}_{track}.ql').write_text(_ENTRY.format(stem=stem,track=track))
    slots=('direct_root_cause','contract_mediated') if roles else ('direct_root_cause',)
    return {'root':out,'stem':stem,'language':profile.language,'std':profile.std,'contract_roles':roles,
            'contract_signatures':{role:get_role_ql_signature(role) for role in roles},
            'declared_slots':slots,'contract_slots':('contract_mediated',) if roles else (),
            'slot_priorities':{slot:i for i,slot in enumerate(slots,1)},'default_priority':10,
            'spec_card':profile.codeql_api_card,'probe_specs':tuple(probe_specs),
            'synth_guidance':'Generalize across unseen codebases using path-sensitive semantic evidence. Never hardcode training identifiers, source filenames, or line numbers.'}


def _without_comments(source):
    out=[]; i=0; quoted=False
    while i<len(source):
        if quoted:
            out.append(source[i])
            if source[i]=='\\' and i+1<len(source):
                i+=1; out.append(source[i])
            elif source[i]=='"':
                quoted=False
        elif source[i]=='"':
            quoted=True; out.append(source[i])
        elif source.startswith('//',i):
            i=source.find('\n',i)
            if i<0: break
            out.append('\n')
        elif source.startswith('/*',i):
            end=source.find('*/',i+2)
            i=len(source) if end<0 else end+2
            continue
        else:
            out.append(source[i])
        i+=1
    return ''.join(out)


def check_static_candidate(qll, forbidden_literals):
    plain=_without_comments(qll)
    if re.search(r'get(?:Start|End)Line\(\)\s*=\s*\d+',plain):
        raise GateError('hardcoded_source_line')
    for token in re.findall(r'"(?:\\.|[^"\\])*"',plain):
        try: literal=json.loads(token)
        except ValueError: literal=token[1:-1]
        if any(marker in literal for marker in ('case_','w_seed_','w_pos_','w_neg_','vr_probe_','bg_c11_','bg_cpp17_')):
            raise GateError('candidate references forbidden training-specific identifier or literal')
        if any(re.search(rf'(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])',literal)
               for name in forbidden_literals if name):
            raise GateError('candidate references forbidden training-specific identifier or literal')


def _split_top(text, sep_re):
    pattern=re.compile(sep_re)
    pieces=[]; start=0; i=0; depth=0; quoted=False
    while i<len(text):
        char=text[i]
        if quoted:
            if char=='\\': i+=2; continue
            if char=='"': quoted=False
        elif char=='"':
            quoted=True
        elif char=='(':
            depth+=1
        elif char==')':
            depth-=1
        elif depth==0 and (match:=pattern.match(text,i)):
            pieces.append(text[start:i])
            i=match.end(); start=i
            continue
        i+=1
    pieces.append(text[start:])
    return pieces


def _check_antipatterns(qll, language):
    plain=_without_comments(qll)
    if language=='c++' and re.search(r'semmle\.code\.cpp\.(?:dataflow\.(?:new\.)?(?:DataFlow|TaintTracking)|ir\.|controlflow\.IRGuards)',plain):
        raise GateError('ql_antipattern:heavy_cpp_ir_import')
    if re.search(r'getA(?:Successor|Predecessor)\s*\+\s*\(',plain):
        raise GateError('ql_antipattern:transitive_successor_closure')
    if 'bindingset[' in plain and 'pragma[noinline]' in plain:
        raise GateError('ql_antipattern:bindingset_with_pragma_noinline')
    for match in re.finditer(r'\bpredicate\s+(\w+)\s*\(([^)]*)\)\s*\{',plain):
        name,params=match.group(1,2)
        depth=1; end=match.end()
        while depth and end<len(plain):
            if plain[end]=='{': depth+=1
            elif plain[end]=='}': depth-=1
            end+=1
        body=plain[match.end():end-1]
        if '.getAChild(' in body and re.search(rf'\b{re.escape(name)}\s*\(',body):
            raise GateError('ql_antipattern:recursive_getAChild')
        if ('BasicBlock' in params and '.ensures' in body and 'bbDominates(' in body):
            raise GateError('ql_antipattern:unanchored_guard_bbdominates')
        names=re.findall(r'\b(?:Expr|BasicBlock)\s+(\w+)',params)
        if len(names)>1:
            pieces=_split_top(body,r'\bor\b')
            if len(pieces)<=1: continue
            if any(any(not re.search(rf'\b{re.escape(name)}\b',piece) for piece in pieces)
                   for name in names):
                raise GateError('ql_antipattern:unbound_param_in_disjunct')


def _span_intersects(row, span):
    begin=(int(row['sl']),int(row['sc'])); end=(int(row['el']),int(row['ec']))
    return begin<=tuple(span['end']) and tuple(span['begin'])<=end


def _check_training_rows(rows,context,check_w_neg):
    missed=[]; false=[]; details=[]
    for ident in context['w_pos_ids']:
        record=context['by_id'][ident]
        relevant=[row for row in rows if row['path']==context['witness_relpath'][ident]
                  and row['function']==record['target_function']]
        alerts=[row for row in relevant if row['kind']=='alert']
        if not any(any(_span_intersects(row,span) for span in record['target_sink_spans'])
                   for row in alerts):
            missed.append(ident)
            if not relevant:
                details.append(ident+':no_row')
            else:
                nearby=alerts or [row for row in relevant if row['kind']=='gap']
                prefix='wrong_span' if alerts else 'gap'
                if nearby:
                    details.extend(f"{ident}:{prefix}:{row['slot']}@L{row['sl']}" for row in nearby)
                else:
                    details.append(ident+':no_row')
    if check_w_neg:
        for ident in context['w_neg_ids']:
            record=context['by_id'][ident]
            alerts=[row for row in rows if row['kind']=='alert'
                    and row['path']==context['witness_relpath'][ident]
                    and row['function']==record['target_function']]
            if alerts:
                false.append(ident)
                details.extend(f"{ident}:{row['slot']}@L{row['sl']}" for row in alerts)
    if missed or false:
        raise GateError(';'.join((['missing_w_pos:'+','.join(missed)] if missed else [])+
                                 (['false_alert_w_neg:'+','.join(false)] if false else [])+
                                 ['details='+','.join(details)]))


def _receipt(receipt,rows,scaffold):
    peak=receipt.get('memory_peak_bytes')
    if peak is None: raise GateError('infra_memory_unmeasured')
    if receipt['wall_seconds'] >= (90 if scaffold['language']=='c++' else 15) or peak>=1024**3:
        raise GateError('training_resource_limit')
    if any(row['slot'] not in scaffold['declared_slots'] for row in rows):
        raise GateError('undeclared_slot')


def _redact(text, forbidden):
    for name in sorted(forbidden,key=len,reverse=True):
        if name: text=text.replace(name,'<redacted>')
    return re.sub(r'vr_probe_[A-Za-z0-9_./-]*','<redacted>',text)[:800]


def _cell(pack,query,db,cache,logs,scaffold,context):
    try:
        receipt,rows=codeql.run_query(db,query,cache=cache,
            timeout=120 if scaffold['language']=='c++' else 30,
            log_path=logs/'query.log')
    except (RuntimeError,ValueError) as exc:
        if 'timeout' in str(exc) or '137' in str(exc):
            raise GateError('training_resource_limit') from None
        raise GateError('candidate_query_failed:'+_redact(str(exc),context['forbidden_literals'])) from None
    _receipt(receipt,rows,scaffold)
    return receipt,rows


def _contract_text(scaffold, bodies):
    return 'import cpp\n'+''.join(
        f'predicate {role}({get_role_ql_signature(role)}) {{ {bodies.get(role,"none()") } }}\n'
        for role in scaffold['contract_roles'])


def _typecheck_overlay_body(role,signature):
    params=[part.strip().split() for part in signature.split(',')]
    terms=[]
    for index,(kind,name) in enumerate(params):
        if kind=='FunctionCall': terms.append(f'{name}.getTarget().hasName("__vr_typecheck_sentinel__")')
        elif kind=='Expr': terms.append(f'{name}.(FunctionCall).getTarget().hasName("__vr_typecheck_sentinel__")')
        elif kind=='Parameter': terms.append(f'{name}.getFunction().hasName("__vr_typecheck_sentinel__")')
        elif kind=='int': terms.append(f'{name} = {index}')
        elif kind=='string': terms.append(f'{name} = "contract_mediated"')
    return ' and '.join(terms)


def _overlay_typecheck(qll,scaffold,context):
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work=Path(temp); pack=work/'pack'; pack.mkdir()
        stem=scaffold['stem']; track='qstar'
        shutil.copy2(scaffold['root']/'qlpack.yml',pack/'qlpack.yml')
        shutil.copy2(scaffold['root']/f'generic_{stem}_{track}.ql',pack/f'generic_{stem}_{track}.ql')
        (pack/f'generic_{stem}_{track}_lib.qll').write_text(qll)
        (pack/f'generic_{stem}_contract.qll').write_text(_contract_text(scaffold,{
            role:_typecheck_overlay_body(role,get_role_ql_signature(role))
            for role in scaffold['contract_roles']}))
        cache=work/'cache'; logs=work/'logs'
        try:
            codeql.compile_pack(pack,[pack/f'generic_{stem}_{track}.ql'],cache,logs)
            _cell(pack,pack/f'generic_{stem}_{track}.ql',context['db_train'],cache,logs,scaffold,context)
        except RuntimeError:
            detail=(logs/'compile.log').read_text(errors='replace') if (logs/'compile.log').exists() else ''
            raise GateError('overlay_typecheck_failed:'+_redact(detail,context['forbidden_literals'])) from None
        finally:
            codeql.rmtree_readonly(cache)
    return {'status':'overlay_typecheck_passed','roles':list(scaffold['contract_roles'])}


def _dynamic_probe(qll,scaffold,context):
    summaries=[]
    for probe in scaffold['probe_specs']:
        role=probe['overlay_hook']; mode=probe.get('probe_mode','add')
        if role not in scaffold['contract_roles'] or mode not in ('add','suppress'):
            raise ValueError('invalid_probe_spec')
        TMP_ROOT.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=TMP_ROOT) as temp:
            work=Path(temp); src=work/'src'; src.mkdir()
            name='vr_probe'+get_language_profile(scaffold['language']).ext
            (src/name).write_text(probe['source'])
            db=codeql.create_database(src,[name],work/'db',language=scaffold['language'],std=scaffold['std'])
            line=probe['source'].splitlines()[probe['sink_line']-1]
            column=line.index(probe['sink_text'])+1
            span={'begin':[probe['sink_line'],column],
                  'end':[probe['sink_line'],column+len(probe['sink_text'])-1]}
            counts=[]; keys=[]
            for overlay in (False,True):
                cell=work/('overlay' if overlay else 'zero'); cell.mkdir()
                pack=cell/'pack'; pack.mkdir(); stem=scaffold['stem']
                shutil.copy2(scaffold['root']/'qlpack.yml',pack/'qlpack.yml')
                shutil.copy2(scaffold['root']/f'generic_{stem}_qstar.ql',pack/f'generic_{stem}_qstar.ql')
                (pack/f'generic_{stem}_qstar_lib.qll').write_text(qll)
                bodies=dict(probe.get('base_overlay_hooks') or {})
                if overlay: bodies[role]=probe['overlay_body']
                (pack/f'generic_{stem}_contract.qll').write_text(_contract_text(scaffold,bodies))
                cache=cell/'cache'; logs=cell/'logs'
                try:
                    codeql.compile_pack(pack,[pack/f'generic_{stem}_qstar.ql'],cache,logs)
                    _,rows=_cell(pack,pack/f'generic_{stem}_qstar.ql',db,cache,logs,scaffold,context)
                except RuntimeError:
                    raise GateError('contract_probe_failed') from None
                finally:
                    codeql.rmtree_readonly(cache)
                hits=[r for r in rows if r['kind']=='alert' and r['path']==name and
                      r['function']==probe['entry_fn'] and r['slot'] in scaffold['contract_slots'] and
                      _span_intersects(r,span)]
                counts.append(len(hits))
                keys.append({(r['path'],r['sl'],r['sc'],r['el'],r['ec'],r['slot']) for r in hits})
            if mode=='add' and (counts[0] or not keys[1]-keys[0]):
                raise GateError('contract_probe_no_increment')
            if mode=='suppress' and (not counts[0] or counts[1]):
                raise GateError('contract_probe_suppress_failed')
            summaries.append({'overlay_hook':role,'probe_mode':mode,'zero_alerts':counts[0],
                              'overlay_alerts':counts[1],'delta':abs(counts[1]-counts[0])})
    return {'status':'dynamic_probe_passed','probes':summaries}


def run_patch_driven_gates(mode,qll,scaffold,context,*,gate4_clean_bg=True,gate5=True,check_w_neg=True):
    if mode not in ('q0_baseline','qstar_calibrated'): raise ValueError('invalid_gate_mode')
    stem=scaffold['stem']; plain=_without_comments(qll)
    if scaffold['contract_roles'] and not re.search(rf'\bimport\s+generic_{stem}_contract\b',plain):
        raise GateError('missing_contract_reference')
    for role in scaffold['contract_roles']:
        if re.search(rf'\bpredicate\s+{role}\s*\(',plain):
            raise GateError('redefined_contract_hook:'+role)
        if not re.search(rf'\b{role}\s*\(',plain):
            raise GateError('missing_contract_reference:'+role)
    _check_antipatterns(qll,scaffold['language'])
    check_static_candidate(qll,context['forbidden_literals'])
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work=Path(temp); pack=work/'pack'; pack.mkdir()
        track='q0' if mode=='q0_baseline' else 'qstar'
        for name in ('qlpack.yml',f'generic_{stem}_contract.qll',f'generic_{stem}_{track}.ql'):
            shutil.copy2(scaffold['root']/name,pack/name)
        (pack/f'generic_{stem}_{track}_lib.qll').write_text(qll)
        query=pack/f'generic_{stem}_{track}.ql'; cache=work/'cache'; logs=work/'logs'
        try:
            try:
                codeql.compile_pack(pack,[query],cache,logs)
            except RuntimeError as exc:
                detail=(logs/'compile.log').read_text(errors='replace') if (logs/'compile.log').exists() else ''
                errors=[line for line in detail.splitlines() if 'ERROR:' in line or 'Error:' in line or 'fatal error' in line.lower()] or detail.splitlines()[-15:] or [str(exc) or 'compile_failed_without_log']
                raise GateError('codeql_compile_error:'+_redact('\n'.join(errors),context['forbidden_literals'])) from None
            receipt,rows=_cell(pack,query,context['db_train'],cache,logs,scaffold,context)
            if mode=='qstar_calibrated': _check_training_rows(rows,context,check_w_neg)
            if mode=='q0_baseline':
                bg={'status':'skipped','reason':'q0_baseline'}
            elif not gate4_clean_bg:
                bg={'status':'skipped','reason':'disabled_by_caller'}
            else:
                _,bg_rows=_cell(pack,query,context['db_clean_bg'],cache,logs,scaffold,context)
                alerts=[r for r in bg_rows if r['kind']=='alert']
                if alerts:
                    slots=','.join(sorted({r['slot'] for r in alerts}))
                    raise GateError(f'clean_background_false_positive;count={len(alerts)};slots={slots}')
                bg={'status':'passed','background_cases':len(context['background_cases']),
                    'alerts':0,'manifest_sha256':context['clean_background_manifest_sha256']}
        finally:
            codeql.rmtree_readonly(cache)
    if mode=='q0_baseline' or not gate5:
        probe={'status':'skipped','reason':'q0_baseline' if mode=='q0_baseline' else 'disabled_by_caller'}
    elif not scaffold['contract_roles']:
        probe={'status':'not_applicable','reason':'zero_contract_roles'}
    elif scaffold['probe_specs']:
        probe=_dynamic_probe(qll,scaffold,context)
    else:
        probe=_overlay_typecheck(qll,scaffold,context)
    return {'receipt':receipt,'rows':rows,'gate4_clean_background':bg,'gate5_probe':probe}


def _ask_qll(client,prompt,max_tokens,reasoning_effort):
    kwargs={'max_tokens':max_tokens}
    params=inspect.signature(client.ask).parameters
    if 'reasoning_effort' in params or any(p.kind==inspect.Parameter.VAR_KEYWORD for p in params.values()):
        kwargs['reasoning_effort']=reasoning_effort
    answer=client.ask([{'role':'user','content':prompt}],**kwargs)
    if not isinstance(answer,dict): raise ValueError('invalid_synthesis_json')
    qll=answer.get('qll')
    if not isinstance(qll,str) or not qll.strip(): raise ValueError('invalid_qll')
    return qll


def _is_syntax_or_truncation_error(diag):
    return (diag=='truncated_llm_response' or diag.startswith((
        'invalid_synthesis_json','invalid_qll','codeql_compile_error:','ql_antipattern:',
        'missing_contract_reference','redefined_contract_hook:','undeclared_slot',
        'hardcoded_source_line')))


def _semantic_score(diag):
    if diag.startswith(('contract_probe','overlay_typecheck_failed')):
        return (0,0)
    if diag.startswith('clean_background_false_positive'):
        match=re.search(r'count=(\d+)',diag)
        return (1,int(match.group(1)) if match else 1)
    if diag.startswith(('missing_w_pos:','false_alert_w_neg:')):
        count=0
        for segment in diag.split(';'):
            if segment.startswith(('missing_w_pos:','false_alert_w_neg:')):
                count+=sum(bool(ident) for ident in segment.split(':',1)[1].split(','))
        return (2,count)
    return None


def _synthesize_track(client,context,scaffold,base,track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress):
    mode='q0_baseline' if track=='q0' else 'qstar_calibrated'
    previous_error=''; previous_qll=''
    best_score=None; best_qll=''; best_error=''
    for round_no in range(1,max_rounds+1):
        qll=None
        prompt=(base+'; track='+track+'; hypothesis='+json.dumps(hypothesis,sort_keys=True)+
                '; training_witnesses='+json.dumps(evidence,sort_keys=True)+
                '; previous_error='+previous_error+'; previous_qll='+json.dumps(previous_qll)+
                ('; best_compiled_error='+best_error+'; best_compiled_qll='+json.dumps(best_qll)
                 if best_qll and best_qll!=previous_qll else '')+
                '; '+scaffold['synth_guidance']+'; JSON only.')
        try:
            qll=_ask_qll(client,prompt,max_tokens,
                         'low' if _is_syntax_or_truncation_error(previous_error) else 'high')
            result=run_patch_driven_gates(mode,qll,scaffold,context,check_w_neg=check_w_neg)
        except BudgetCapReached:
            return {'lib':None,'status':'budget_exhausted','diagnostic':'budget_cap_reached','gate':None}
        except RuntimeError as exc:
            if not str(exc).startswith('llm_transport_'): raise
            diagnostic=str(exc)
            rounds.append({'round':round_no,'passed':False,'diagnostic':diagnostic})
            if on_progress: on_progress(rounds,diagnostic)
            return {'lib':None,'status':'transport_failed','diagnostic':diagnostic,'gate':None}
        except ValueError as exc:
            diagnostic=str(exc)
            rounds.append({'round':round_no,'passed':False,'diagnostic':diagnostic[:1600]})
            if on_progress: on_progress(rounds,diagnostic)
            if diagnostic=='infra_memory_unmeasured':
                return {'lib':None,'status':'infra_failed','diagnostic':diagnostic,'gate':None}
            score=_semantic_score(diagnostic)
            if score is not None and qll is not None and (best_score is None or score<=best_score):
                best_score=score; best_qll=qll; best_error=diagnostic[:1600]
            previous_error=diagnostic[:1600]
            if qll is not None: previous_qll=qll
            continue
        rounds.append({'round':round_no,'passed':True})
        if on_progress: on_progress(rounds,'')
        return {'lib':qll,'status':'passed','diagnostic':'','gate':result}
    return {'lib':None,'status':'failed','diagnostic':previous_error,'gate':None}


class _TrackBudgetClient:
    def __init__(self,client,track_cap):
        self._client=client
        self.start_spent=float(getattr(client,'spent',0.0))
        self.track_cap=track_cap

    @property
    def calls(self): return getattr(self._client,'calls',0)

    @property
    def spent(self): return getattr(self._client,'spent',0.0)

    def ask(self,messages,**kwargs):
        if float(getattr(self._client,'spent',0.0))-self.start_spent>=self.track_cap:
            raise BudgetCapReached('budget_cap_reached')
        parameters=inspect.signature(self._client.ask).parameters
        accepted={key:value for key,value in kwargs.items() if key in parameters or
                  any(param.kind==inspect.Parameter.VAR_KEYWORD for param in parameters.values())}
        if hasattr(self._client,'max_usd'):
            original=self._client.max_usd
            self._client.max_usd=min(original,self.start_spent+self.track_cap)
            try: result=self._client.ask(messages,**accepted)
            finally: self._client.max_usd=original
        else:
            result=self._client.ask(messages,**accepted)
        if float(getattr(self._client,'spent',0.0))-self.start_spent>self.track_cap+1e-12:
            raise BudgetCapReached('budget_cap_reached')
        return result


def _track_prompt_base(scaffold):
    return ('Return one JSON object with qll as complete CodeQL library text. Export site(Expr source, Expr sink, string slot), '
            'alert(Expr source, Expr sink), gap(Expr source, Expr sink). Contract signatures='+
            json.dumps(scaffold['contract_signatures'],sort_keys=True)+'; slots='+
            json.dumps(scaffold['declared_slots'])+'; CodeQL card='+scaffold['spec_card']+
            ('; import generic_'+scaffold['stem']+'_contract and call all listed contract signatures; '
             'do not redefine them locally.' if scaffold['contract_roles'] else
             '; contract import unnecessary; use only slot direct_root_cause.'))


def run_patch_driven_synthesis(client,context,scaffold=None,*,scaffold_q0=None,scaffold_qstar=None,
                                 per_track_max_usd=None,max_rounds=6,max_tokens=65536,
                                 ablation_mode='full',on_progress=None):
    if ablation_mode not in ALLOWED_ABLATION_MODES: raise ValueError('invalid_ablation_mode')
    scaffold_q0=scaffold_q0 or scaffold
    scaffold_qstar=scaffold_qstar or scaffold
    if scaffold_q0 and scaffold_qstar and any(scaffold_q0[key]!=scaffold_qstar[key] for key in ('stem','language','std')):
        raise ValueError('mismatched_track_scaffolds')
    spent_before=float(getattr(client,'spent',0.0))
    client_max_usd=float(client.max_usd) if hasattr(client,'max_usd') else None
    available=max(0.0,client_max_usd-spent_before) if client_max_usd is not None else None
    tracks=2 if ablation_mode=='full' else 1
    if per_track_max_usd is not None:
        if per_track_max_usd<=0 or available is not None and tracks*per_track_max_usd>available+1e-12:
            raise ValueError('invalid_per_track_max_usd')
        track_cap=float(per_track_max_usd)
    else:
        track_cap=available/tracks if available is not None else None
    budget={'client_max_usd':client_max_usd,'spent_before_usd':spent_before,
            'available_usd':available,'per_track_cap_usd':track_cap}
    q0_rounds=[]; qstar_rounds=[]
    usage={'q0':{'llm_calls':0,'usd':0.0,'budget_cap_usd':None},
           'qstar':{'llm_calls':0,'usd':0.0,'budget_cap_usd':None}}
    def execute(track,track_scaffold,hypothesis,evidence,check_w_neg,rounds):
        calls=getattr(client,'calls',0); spent=float(getattr(client,'spent',0.0))
        track_client=_TrackBudgetClient(client,track_cap) if track_cap is not None else client
        result=_synthesize_track(track_client,context,track_scaffold,_track_prompt_base(track_scaffold),
                                 track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress)
        usage[track]={'llm_calls':getattr(client,'calls',0)-calls,
                      'usd':float(getattr(client,'spent',0.0))-spent,'budget_cap_usd':track_cap}
        return result
    q0=None; qstar=None; q0_status='skipped_by_ablation'; qstar_status='skipped_by_ablation'
    if ablation_mode in ('full','budget_matched_q0'):
        q0=execute('q0',scaffold_q0,context['s0'],[],True,q0_rounds)
        q0_status=q0['status']
        if q0_status=='infra_failed': qstar_status='skipped_infra'
        elif q0_status=='transport_failed': qstar_status='skipped_transport'
    if q0_status not in ('infra_failed','transport_failed') and ablation_mode!='budget_matched_q0':
        ids=context['w_pos_ids'] if ablation_mode=='no_wneg' else context['w_pos_ids']+context['w_neg_ids']
        evidence=[{'id':ident,'source':context['sources'][ident],
                   'target_sink_spans':context['by_id'][ident]['target_sink_spans'],
                   'scenario_tag':context['by_id'][ident].get('scenario_tag'),
                   'origin':context['by_id'][ident]['origin'],
                   'expected':'alert' if ident in context['w_pos_ids'] else 'quiet'} for ident in ids]
        hypothesis=context['s0'] if ablation_mode=='no_hypcal' else context['s_star']
        if ablation_mode=='no_wneg':
            hypothesis=deepcopy(hypothesis)
            hypothesis['certified_boundary_witness_ids']=[ident for ident in hypothesis.get('certified_boundary_witness_ids',[]) if ident in context['w_pos_ids']]
        qstar=execute('qstar',scaffold_qstar,hypothesis,evidence,ablation_mode!='no_wneg',qstar_rounds)
        qstar_status=qstar['status']
    if q0_status=='infra_failed' or qstar_status=='infra_failed':
        status='synth_failed'; pack_mode=None; diagnostic='infra_memory_unmeasured'
    elif q0_status=='transport_failed':
        status='synth_failed'; pack_mode=None; diagnostic=q0['diagnostic']
    elif ablation_mode=='budget_matched_q0':
        status='ready_to_freeze' if q0_status=='passed' else 'synth_failed'
        pack_mode='q0_only' if q0_status=='passed' else None
        diagnostic='' if q0_status=='passed' else q0['diagnostic']
    elif ablation_mode=='full':
        if q0_status=='passed' and qstar_status=='passed':
            status='ready_to_freeze'; pack_mode='paired'; diagnostic=''
        elif qstar_status=='passed':
            status='ready_to_freeze'; pack_mode='qstar_only'; diagnostic=''
        elif q0_status=='passed':
            status='ready_to_freeze'; pack_mode='q0_only'; diagnostic=qstar['diagnostic']
        else:
            status='synth_failed'; pack_mode=None; diagnostic=qstar['diagnostic'] or q0['diagnostic']
    else:
        status='ready_to_freeze' if qstar_status=='passed' else 'synth_failed'
        pack_mode='qstar_only' if qstar_status=='passed' else None
        diagnostic='' if qstar_status=='passed' else qstar['diagnostic']
    selected_gate=qstar['gate'] if qstar and qstar['gate'] else q0['gate'] if pack_mode=='q0_only' and q0 else None
    bg=selected_gate['gate4_clean_background'] if selected_gate else None
    probe=selected_gate['gate5_probe'] if selected_gate else None
    return {'status':status,'pack_mode':pack_mode,'ablation_mode':ablation_mode,
            'q0_status':q0_status,'qstar_status':qstar_status,
            'q0_diagnostic':q0['diagnostic'] if q0 else '',
            'qstar_diagnostic':qstar['diagnostic'] if qstar else '',
            'q0_lib':q0['lib'] if q0 else None,'qstar_lib':qstar['lib'] if qstar else None,
            'stage_c_budget':budget,'track_usage':usage,
            'gate4_clean_background':bg,'gate5_probe':probe,
            'q0_rounds':q0_rounds,'qstar_rounds':qstar_rounds,'rounds':{'q0':q0_rounds,'qstar':qstar_rounds},
            'diagnostic':diagnostic}


def freeze_patch_driven_pack(out_pack_dir,context,scaffold,q0_lib,qstar_lib,*,pack_key,
                             pack_mode='paired',ablation_mode='full',provisional_ablation=False,
                             gate4_clean_background=None,gate5_probe=None,
                             scaffold_q0=None,scaffold_qstar=None):
    if not isinstance(pack_key,str) or not re.fullmatch(r'[a-z0-9_-]+',pack_key):
        raise ValueError('invalid_pack_key')
    expected={'paired':(True,True),'q0_only':(True,False),'qstar_only':(False,True)}
    if expected.get(pack_mode)!=(q0_lib is not None,qstar_lib is not None):
        raise ValueError('invalid_pack_mode')
    sc_q0=scaffold_q0 or scaffold
    sc_qstar=scaffold_qstar or scaffold
    if pack_mode=='paired' and any(sc_q0[key]!=sc_qstar[key] for key in ('stem','language','std')):
        raise ValueError('mismatched_track_scaffolds')
    chosen=sc_q0 if pack_mode=='q0_only' else sc_qstar
    merged_roles=tuple(sorted(set(sc_q0['contract_roles']) | set(sc_qstar['contract_roles']))) if pack_mode=='paired' else tuple(chosen['contract_roles'])
    slots=('direct_root_cause','contract_mediated') if merged_roles else ('direct_root_cause',)
    path=Path(out_pack_dir); path.mkdir(parents=True)
    stem=chosen['stem']; contract=f'generic_{stem}_contract.qll'
    shutil.copy2(chosen['root']/'qlpack.yml',path/'qlpack.yml')
    (path/contract).write_text('import cpp\n'+''.join(f'predicate {role}({get_role_ql_signature(role)}) {{ none() }}\n' for role in merged_roles))
    for track,lib,track_scaffold in (('q0',q0_lib,sc_q0),('qstar',qstar_lib,sc_qstar)):
        if lib is not None:
            query=f'generic_{stem}_{track}.ql'
            shutil.copy2(track_scaffold['root']/query,path/query)
            (path/f'generic_{stem}_{track}_lib.qll').write_text(lib)
    meta={'pack_key':pack_key,'seed_id':context['bundle']['seed_id'],
          'calibration_bundle_sha256':context['calibration_bundle_sha256'],
          'mode':'patch_driven','family':None,'language':chosen['language'],'std':chosen['std'],
          'pack_mode':pack_mode,'ablation_mode':ablation_mode,'provisional_ablation':provisional_ablation,
          'native_fault_property':context['bundle']['native_fault_property'],
          's_star_winner_sha256':context.get('s_star',{}).get('winner_sha256'),
          'clean_background_manifest_sha256':context['clean_background_manifest_sha256'],
          'gate4_clean_background':gate4_clean_background,'gate5_probe':gate5_probe,
          'slots':list(slots),'slot_priorities':{slot:i for i,slot in enumerate(slots,1)},
          'default_priority':chosen['default_priority'],
          'contract_signatures':{role:get_role_ql_signature(role) for role in merged_roles},
          'q0_contract_roles':list(sc_q0['contract_roles']) if q0_lib is not None else None,
          'qstar_contract_roles':list(sc_qstar['contract_roles']) if qstar_lib is not None else None,
          'contract_file':contract,'q0_query':f'generic_{stem}_q0.ql' if q0_lib is not None else None,
          'qstar_query':f'generic_{stem}_qstar.ql' if qstar_lib is not None else None,
          'csv_columns':list(codeql.CSV_COLUMNS)}
    (path/'pack.json').write_text(json.dumps(meta,sort_keys=True,indent=2)+'\n')
    names=sorted(p.name for p in path.iterdir())
    (path/'SHA256SUMS').write_text(''.join(hashlib.sha256((path/name).read_bytes()).hexdigest()+'  '+name+'\n' for name in names))
    return verify_pack_dir(path)


def run_patch_driven(calibration_bundle,out,client,*,max_rounds=6,max_tokens=65536,
                     ablation_mode='full',allow_provisional_ablation=False,stem=None,probe_specs=(),
                     per_track_max_usd=None):
    if ablation_mode not in ALLOWED_ABLATION_MODES: raise ValueError('invalid_ablation_mode')
    if allow_provisional_ablation and ablation_mode=='full':
        raise ValueError('provisional_ablation_requires_ablation_mode')
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work=Path(temp)
        context=load_patch_driven_intake(calibration_bundle,work/'intake',
                                         allow_provisional_ablation=allow_provisional_ablation)
        if stem is None:
            seed_key=str(context['bundle']['seed_id'])
            stem='p'+re.sub(r'[^a-z0-9]','',seed_key.lower())[:8]
        scaffold_q0=(render_patch_driven_scaffold(work/'scaffold_q0',context['s0'],
            language=context['language'],std=context['std'],stem=stem,probe_specs=())
            if ablation_mode in ('full','budget_matched_q0') else None)
        star_spec=context['s0'] if ablation_mode=='no_hypcal' else context['s_star']
        scaffold_qstar=(render_patch_driven_scaffold(work/'scaffold_qstar',star_spec,
            language=context['language'],std=context['std'],stem=stem,probe_specs=probe_specs)
            if ablation_mode in ('full','no_hypcal','no_wneg') else None)
        scaffold=scaffold_qstar or scaffold_q0
        synthesis=run_patch_driven_synthesis(client,context,scaffold,
            scaffold_q0=scaffold_q0,scaffold_qstar=scaffold_qstar,
            per_track_max_usd=per_track_max_usd,max_rounds=max_rounds,
            max_tokens=max_tokens,ablation_mode=ablation_mode)
        frozen=None
        if synthesis['status']=='ready_to_freeze':
            key='patch-'+scaffold['stem']+'-'+re.sub(r'[^a-z0-9_-]','-',context['bundle']['seed_id'].lower())
            frozen=freeze_patch_driven_pack(out/'frozen_pack',context,scaffold,
                   synthesis['q0_lib'],synthesis['qstar_lib'],pack_key=key,
                   pack_mode=synthesis['pack_mode'],ablation_mode=ablation_mode,
                   provisional_ablation=context['provisional_ablation'],
                   gate4_clean_background=synthesis['gate4_clean_background'],
                   gate5_probe=synthesis['gate5_probe'],
                   scaffold_q0=scaffold_q0,scaffold_qstar=scaffold_qstar)
        report={k:v for k,v in synthesis.items() if k not in ('q0_lib','qstar_lib')}
        report['pack_dir']=str(frozen['path']) if frozen else None
        report['calibration_bundle_sha256']=context['calibration_bundle_sha256']
        (out/'synthesis-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    return report
