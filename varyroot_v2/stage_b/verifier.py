"""Language-level layered verification of synthetic counterfactual witnesses."""
import os
import re
import subprocess
import tempfile
from pathlib import Path

from varyroot_v2.core.config import TMP_ROOT, get_cbmc_bin, get_esbmc_bin, get_cbmc_ld_library_path
from varyroot_v2.core.evidence import make_tool_evidence, fuse_evidences, classify_native_fault_property, fault_properties_compatible
from varyroot_v2.core.languages import get_language_profile

# Frozen P2-v2 three-branch bridge. Only generated drivers include it.
_BMC_INTRINSICS = r'''#ifndef VR_BMC_INTRINSICS_H
#define VR_BMC_INTRINSICS_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
#if defined(__CPROVER__)
void __CPROVER_assume(int);
int nondet_int(void);
unsigned int nondet_uint(void);
size_t nondet_size_t(void);
unsigned char nondet_uchar(void);
#define VR_ASSUME(c) __CPROVER_assume(c)
#define VR_NONDET_INT() nondet_int()
#define VR_NONDET_UINT() nondet_uint()
#define VR_NONDET_SIZE() nondet_size_t()
#define VR_NONDET_U8() nondet_uchar()
#elif defined(VR_TOOL_ESBMC)
unsigned long nondet_ulong(void);
#define VR_ASSUME(c) __ESBMC_assume((c) != 0)
#define VR_NONDET_INT() nondet_int()
#define VR_NONDET_UINT() nondet_uint()
#define VR_NONDET_SIZE() ((size_t)nondet_ulong())
#define VR_NONDET_U8() nondet_uchar()
#else
static inline int vr_fallback_int(void) { return 0; }
static inline unsigned int vr_fallback_uint(void) { return 0; }
static inline size_t vr_fallback_size(void) { return 0; }
static inline unsigned char vr_fallback_u8(void) { return 0; }
#define VR_ASSUME(c) ((void)(c))
#define VR_NONDET_INT() vr_fallback_int()
#define VR_NONDET_UINT() vr_fallback_uint()
#define VR_NONDET_SIZE() vr_fallback_size()
#define VR_NONDET_U8() vr_fallback_u8()
#endif
#ifdef __cplusplus
}
#endif
#endif
'''
_FORBIDDEN = re.compile(r'(?<![A-Za-z0-9_])(?:__CPROVER_|__ESBMC_|__VERIFIER_|VR_ASSUME\b|nondet_)[A-Za-z0-9_]*')
_NAME = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_TYPES = {'int', 'unsigned int', 'size_t', 'uint8_t', 'const int *', 'int *'}
_CBMC_CHECKS = ('--unwinding-assertions', '--bounds-check', '--pointer-check', '--pointer-overflow-check',
                '--div-by-zero-check', '--signed-overflow-check', '--memory-leak-check')
_ESBMC_CHECKS = ('--overflow-check', '--memory-leak-check', '--multi-property', '-DVR_TOOL_ESBMC')
_FUZZ_CHECKS = ('-O1', '-g', '-fno-inline', '-fsanitize=fuzzer,address,undefined',
                '-fno-sanitize-recover=all', '-fsanitize-address-use-after-scope')
_ASAN_OPTIONS = 'detect_leaks=1:abort_on_error=1:halt_on_error=1'
_UBSAN_OPTIONS = 'halt_on_error=1:abort_on_error=1:print_stacktrace=1'


def _strip_noncode(source):
    out=[]; i=0; n=len(source); state='code'; raw_end=None
    while i<n:
        c=source[i]; nxt=source[i:i+2]
        if state=='code':
            if nxt=='//': state='line'; out.extend('  '); i+=2; continue
            if nxt=='/*': state='block'; out.extend('  '); i+=2; continue
            if nxt=='R"':
                opening=source.find('(',i+2)
                if opening!=-1:
                    delimiter=source[i+2:opening]
                    if len(delimiter)<=16 and not any(x.isspace() or x in '()\\' for x in delimiter):
                        raw_end=')'+delimiter+'"'; state='raw'
                        out.extend(' '*(opening-i+1)); i=opening+1; continue
            if c=='"': state='string'; out.append(' '); i+=1; continue
            if c=="'": state='char'; out.append(' '); i+=1; continue
            out.append(c); i+=1; continue
        if state=='line':
            out.append('\n' if c=='\n' else ' ')
            if c=='\n': state='code'
            i+=1; continue
        if state=='block':
            if nxt=='*/': out.extend('  '); i+=2; state='code'; continue
            out.append('\n' if c=='\n' else ' '); i+=1; continue
        if state=='raw':
            if source.startswith(raw_end,i): out.extend(' '*len(raw_end)); i+=len(raw_end); state='code'; continue
            out.append('\n' if c=='\n' else ' '); i+=1; continue
        if c=='\\' and i+1<n:
            out.extend((' ','\n' if source[i+1]=='\n' else ' ')); i+=2; continue
        out.append('\n' if c=='\n' else ' ')
        if (state=='string' and c=='"') or (state=='char' and c=="'"): state='code'
        i+=1
    return ''.join(out)


def validate_witness_source_hygiene(source: str) -> None:
    if not isinstance(source, str):
        raise ValueError('invalid_witness_source')
    if _FORBIDDEN.search(_strip_noncode(source)):
        raise ValueError('forbidden_verifier_intrinsic')


def _check_driver_inputs(target_filename, target_function, params, std):
    if Path(target_filename).name != target_filename or not _NAME.fullmatch(target_function):
        raise ValueError('invalid_driver_target')
    get_language_profile('c++' if std.startswith('c++') else 'c',std)
    if not isinstance(params,list) or any(not isinstance(p,dict) for p in params) or len({p.get('name') for p in params}) != len(params):
        raise ValueError('invalid_driver_params')
    for p in params:
        if not isinstance(p,dict) or not _NAME.fullmatch(str(p.get('name',''))) or p.get('type') not in _TYPES:
            raise ValueError('invalid_driver_params')
        if p.get('min') is not None and not isinstance(p['min'],int): raise ValueError('invalid_driver_params')
        if p.get('max') is not None and not isinstance(p['max'],int): raise ValueError('invalid_driver_params')
        if p.get('min') is not None and p.get('max') is not None and p['min']>p['max']: raise ValueError('invalid_driver_params')
        if p['type'] in ('int *','const int *') and (not isinstance(p.get('array_len',4),int) or p.get('array_len',4)<1):
            raise ValueError('invalid_driver_params')


def build_bmc_driver(target_filename: str, *, target_function: str, params: list[dict], std: str, include_assert: bool = False) -> str:
    _check_driver_inputs(target_filename,target_function,params,std)
    lines=['#include "bmc_intrinsics.h"']
    if include_assert:
        lines+=['#undef NDEBUG','#include <cassert>' if std.startswith('c++') else '#include <assert.h>']
    lines += [f'#include "{target_filename}"','int main(void) {']
    args=[]
    macros={'int':'VR_NONDET_INT()','unsigned int':'VR_NONDET_UINT()','size_t':'VR_NONDET_SIZE()','uint8_t':'VR_NONDET_U8()'}
    for p in params:
        name=p['name']; typ=p['type']; args.append(name)
        if typ in ('int *','const int *'):
            count=p.get('array_len',4); arr=name+'_storage'
            lines.append(f'    int {arr}[{count}];')
            for i in range(count):
                element=f'{arr}[{i}]'
                lines.append(f'    {element}=VR_NONDET_INT();')
                if p.get('min') is not None: lines.append(f"    VR_ASSUME({element}>={p['min']});")
                if p.get('max') is not None: lines.append(f"    VR_ASSUME({element}<={p['max']});")
            if p.get('nullable',False):
                lines += [f'    uint8_t {name}_null=VR_NONDET_U8();',f'    VR_ASSUME({name}_null<=1);',
                          f'    {typ} {name}={name}_null ? NULL : {arr};']
            else: lines.append(f'    {typ} {name}={arr};')
        else:
            lines.append(f'    {typ} {name}={macros[typ]};')
            if p.get('min') is not None: lines.append(f"    VR_ASSUME({name}>={p['min']});")
            if p.get('max') is not None: lines.append(f"    VR_ASSUME({name}<={p['max']});")
    lines += [f"    return {target_function}({', '.join(args)}) == -999;",'}']
    return '\n'.join(lines)+'\n'


def build_fuzz_driver(target_filename: str, *, target_function: str, params: list[dict], std: str) -> str:
    _check_driver_inputs(target_filename,target_function,params,std)
    lines=['#include <stdint.h>','#include <stddef.h>',f'#include "{target_filename}"',
           'static volatile int vr_fuzz_sink = 0;',
           'static uint32_t vr_u32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1]<<8) | ((uint32_t)p[2]<<16) | ((uint32_t)p[3]<<24); }',
           'static uint64_t vr_u64(const uint8_t *p) { return (uint64_t)vr_u32(p) | ((uint64_t)vr_u32(p+4)<<32); }']
    prefix='extern "C" ' if std.startswith('c++') else ''
    lines += [prefix+'int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {']
    needed=0
    for p in params:
        needed += (p.get('array_len',4)*4 + (1 if p.get('nullable',False) else 0)) if p['type'] in ('int *','const int *') else {'int':4,'unsigned int':4,'size_t':8,'uint8_t':1}[p['type']]
    lines.append(f'    if (size < {needed}) return 0;')
    offset=0; args=[]
    for p in params:
        name=p['name']; typ=p['type']; args.append(name)
        if typ in ('int *','const int *'):
            count=p.get('array_len',4); arr=name+'_storage'
            lines.append(f'    int {arr}[{count}];')
            for i in range(count):
                element=f'{arr}[{i}]'; lines.append(f'    {element}=(int)(int32_t)vr_u32(data+{offset});'); offset+=4
                if p.get('min') is not None: lines.append(f"    if ({element}<{p['min']}) return 0;")
                if p.get('max') is not None: lines.append(f"    if ({element}>{p['max']}) return 0;")
            if p.get('nullable',False):
                lines.append(f'    {typ} {name}=(data[{offset}]&1u) ? NULL : {arr};'); offset+=1
            else: lines.append(f'    {typ} {name}={arr};')
        else:
            expr={'int':f'(int)(int32_t)vr_u32(data+{offset})',
                  'unsigned int':f'(unsigned int)vr_u32(data+{offset})',
                  'size_t':f'(size_t)vr_u64(data+{offset})',
                  'uint8_t':f'(uint8_t)data[{offset}]'}[typ]
            lines.append(f'    {typ} {name}={expr};')
            offset+= {'int':4,'unsigned int':4,'size_t':8,'uint8_t':1}[typ]
            if p.get('min') is not None: lines.append(f"    if ({name}<{p['min']}) return 0;")
            if p.get('max') is not None: lines.append(f"    if ({name}>{p['max']}) return 0;")
    lines += [f"    vr_fuzz_sink = vr_fuzz_sink ^ {target_function}({', '.join(args)});",'    return 0;','}']
    return '\n'.join(lines)+'\n'

def parse_cbmc_output(output):
    files={}; failures=[]
    for line in output.splitlines():
        location=re.match(r'^(.+\.(?:c|cpp)) function (\S+)$',line.strip())
        if location:
            files[location.group(2)]=location.group(1)
            continue
        property_line=re.match(r'^\[([^]]+)\] line\s+(\d+)\s+(.+): FAILURE$',line.strip())
        if property_line:
            function=property_line.group(1).split('.')[0]
            description=property_line.group(3)
            failures.append({'function_name':function,'file_name':files.get(function,''),
                             'line_no':int(property_line.group(2)),'description':description,
                             'is_unwinding':'unwind' in (property_line.group(1)+' '+description).lower()})
    return failures


def parse_esbmc_output(output):
    failures=[]; filename=''; function=''
    for line in output.splitlines():
        section=re.match(r'^(.+\.(?:c|cpp)), function (.+)$',line.strip())
        if section:
            filename=section.group(1); function=section.group(2)
            continue
        property_line=re.match(r'^FAILED\s+\[([^]]+)\]\s+line\s+(\d+)\s+(.+)$',line.strip())
        if property_line:
            prop=property_line.group(1); description=property_line.group(3)
            failures.append({'function_name':function or prop.split('.')[0], 'file_name':filename,
                             'line_no':int(property_line.group(2)),'description':description,
                             'is_unwinding':'unwind' in (prop+' '+description).lower()})
    return failures


def _function_matches(actual, expected):
    return bool(re.search(r'(?<![A-Za-z0-9_])'+re.escape(expected)+r'(?:\(|$)',actual))


def _file_matches(actual, expected):
    return Path(actual).name == Path(expected).name or actual.endswith('/'+expected)


def attribute_bmc_failures(failures, *, target_function, sink_line, target_filename):
    real=[f for f in failures if not f['is_unwinding']]
    if not real:
        return {'execution_status':'ok','outcome':'undetermined','unwinding_failed':bool(failures),
                'abstention_reason':'unwinding_assertion_failed' if failures else 'no_failure_property'}
    if any(Path(f['file_name']).name.startswith('driver_bmc.') or f['function_name']=='main' for f in real):
        return {'execution_status':'invalid_witness_setup','outcome':'undetermined','unwinding_failed':False,
                'abstention_reason':'driver_layer_failure'}
    matching=[f for f in real if _file_matches(f['file_name'],target_filename)
              and _function_matches(f['function_name'],target_function) and f['line_no']==sink_line]
    if matching:
        if any('pointer null' in f['description'].lower() for f in matching):
            matching=[f for f in matching if not any(token in f['description'].lower()
                      for token in ('deallocated dynamic object','dead object','pointer outside object bounds'))]
        properties=list(dict.fromkeys(classify_native_fault_property(f['description']) for f in matching))
        return {'execution_status':'ok','outcome':'counterexample_found','unwinding_failed':False,
                'abstention_reason':None,'attributed':'target_sink',
                'fault_properties':properties,'fault_property':properties[0]}
    return {'execution_status':'invalid_witness_setup','outcome':'undetermined','unwinding_failed':False,
            'abstention_reason':'unattributed_failure_location'}


def parse_libfuzzer_output(exit_code, stdout, stderr, *, target_function, sink_line,
                           target_filename, timed_out=False, build_error=False):
    if build_error:
        return {'execution_status':'build_error','outcome':'undetermined','abstention_reason':'fuzz_build_failed'}
    if timed_out:
        return {'execution_status':'timeout','outcome':'undetermined','abstention_reason':'fuzz_timeout'}
    output=stdout+'\n'+stderr
    if re.search(r'SUMMARY: libFuzzer: (timeout|out-of-memory)',output,re.I):
        return {'execution_status':'timeout','outcome':'undetermined','abstention_reason':'fuzz_timeout_or_oom'}
    crash=bool(re.search(r'AddressSanitizer|UndefinedBehaviorSanitizer|LeakSanitizer|runtime error:|Assertion.*failed|assertion.*failed|DEADLYSIGNAL|\bSEGV\b|\bABRT\b|\bFPE\b',output,re.I))
    if crash:
        primary=re.split(r'freed by thread|previously allocated by thread',output,1,flags=re.I)[0]
        marker=Path(target_filename).name+':'+str(sink_line)
        frames=[line for line in primary.splitlines() if re.search(r'#\d+\s+',line)]
        if any(marker in line and _function_matches(line,target_function) for line in frames):
            fault=classify_native_fault_property(primary)
            return {'execution_status':'ok','outcome':'counterexample_found','abstention_reason':None,
                    'attributed':'target_sink','fault_property':fault,'fault_properties':[fault]}
        if frames and any('driver_fuzz.' in line or 'LLVMFuzzerTestOneInput' in line for line in frames):
            return {'execution_status':'invalid_witness_setup','outcome':'undetermined',
                    'abstention_reason':'driver_layer_failure'}
        return {'execution_status':'invalid_witness_setup','outcome':'undetermined',
                'abstention_reason':'unattributed_failure_location'}
    if exit_code==0:
        return {'execution_status':'ok','outcome':'no_counterexample_within_budget','abstention_reason':None}
    return {'execution_status':'exec_error','outcome':'undetermined','abstention_reason':'fuzz_unknown_exit'}


def _invoke(command, cwd, timeout_s, env):
    try:
        p=subprocess.run(command,cwd=cwd,env=env,capture_output=True,text=True,errors='replace',timeout=timeout_s)
        return {'command':[str(x) for x in command],'exit_code':p.returncode,'stdout':p.stdout,
                'stderr':p.stderr,'timed_out':False}
    except subprocess.TimeoutExpired as exc:
        def decode(value):
            return value.decode('utf-8','replace') if isinstance(value,bytes) else (value or '')
        return {'command':[str(x) for x in command],'exit_code':None,'stdout':decode(exc.stdout),
                'stderr':decode(exc.stderr),'timed_out':True}
    except OSError as exc:
        return {'command':[str(x) for x in command],'exit_code':None,'stdout':'','stderr':str(exc),
                'timed_out':False}


def _bmc_command(method, driver, std, unwind_bound, *, sanitizer_flags=None):
    if method=='bmc_cbmc':
        binary=get_cbmc_bin()
        flags=['--unwind',str(unwind_bound),*_CBMC_CHECKS,'--c11' if std=='c11' else '--cpp11']
    else:
        binary=get_esbmc_bin()
        flags=['--unwind',str(unwind_bound),*_ESBMC_CHECKS,'--std',std]
    if any('unsigned-integer-overflow' in str(flag) for flag in (sanitizer_flags or ())):
        flags.append('--unsigned-overflow-check')
    return binary, flags, ([str(binary),str(driver),*flags] if binary else None)


def _scope(method, std, timeout_s, flags):
    language='c++' if std.startswith('c++') else 'c'
    tool={'bmc_cbmc':'CBMC','bmc_esbmc':'ESBMC','fuzz_libfuzzer_asan_ubsan':'clang/libFuzzer+ASan/UBSan'}[method]
    version={'bmc_cbmc':'5.95.1','bmc_esbmc':'8.9.0','fuzz_libfuzzer_asan_ubsan':'clang-18'}[method]
    return {'language':language,'std':std,'tool':tool,'tool_version':version,
            'unwind_bound':None if method.startswith('fuzz') else int(flags[1]),
            'unwinding_assertions':None if method.startswith('fuzz') else True,
            'timeout_s':timeout_s,'flags':list(flags),
            'model_assumptions':['bounded generated inputs','tool-specific library model'] if method.startswith('bmc')
                                else ['structured generated inputs','observed paths only']}


def _record(method, origin, std, timeout_s, flags, parsed, raw):
    metadata={key:value for key,value in parsed.items() if key not in ('execution_status','outcome','unwinding_failed','abstention_reason')}
    return make_tool_evidence(origin=origin,method=method,outcome=parsed['outcome'],
                              execution_status=parsed['execution_status'],scope=_scope(method,std,timeout_s,flags),
                              unwinding_failed=parsed.get('unwinding_failed',False),
                              abstention_reason=parsed.get('abstention_reason'),raw=raw,**metadata)


def _run_bmc(method, driver, std, origin, target_function, sink_line, target_filename,
             unwind_bound, timeout_s, *, sanitizer_flags=None):
    binary,flags,command=_bmc_command(method,driver,std,unwind_bound,sanitizer_flags=sanitizer_flags)
    if binary is None:
        parsed={'execution_status':'exec_error','outcome':'undetermined','abstention_reason':'tool_binary_missing'}
        return _record(method,origin,std,timeout_s,flags,parsed,None)
    env=os.environ.copy()
    if method=='bmc_cbmc' and get_cbmc_ld_library_path():
        env['LD_LIBRARY_PATH']=get_cbmc_ld_library_path()+(':'+env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
    raw=_invoke(command,driver.parent,timeout_s,env)
    output=raw['stdout']+'\n'+raw['stderr']
    if raw['timed_out']:
        parsed={'execution_status':'timeout','outcome':'undetermined','abstention_reason':'bmc_timeout'}
    else:
        failures=parse_cbmc_output(output) if method=='bmc_cbmc' else parse_esbmc_output(output)
        if failures:
            parsed=attribute_bmc_failures(failures,target_function=target_function,sink_line=sink_line,target_filename=target_filename)
        elif raw['exit_code']==0 and 'VERIFICATION SUCCESSFUL' in output and 'VERIFICATION FAILED' not in output:
            parsed={'execution_status':'ok','outcome':'verified_within_bound','abstention_reason':None}
        elif raw['exit_code']!=0 and re.search(r'PARSING ERROR|TYPECHECKING ERROR|CONVERSION ERROR|unsupported|:\d+:\d+:\s*error:',output,re.I):
            parsed={'execution_status':'parse_error','outcome':'undetermined','abstention_reason':'bmc_frontend_error'}
        elif 'VERIFICATION FAILED' in output:
            parsed={'execution_status':'ok','outcome':'undetermined','abstention_reason':'failure_without_property'}
        else:
            parsed={'execution_status':'exec_error','outcome':'undetermined','abstention_reason':'bmc_exec_error'}
        parsed['failures']=failures
    return _record(method,origin,std,timeout_s,flags,parsed,raw)

def _syntax_check(target, driver, std, timeout_s):
    compiler=get_language_profile('c++' if std.startswith('c++') else 'c',std).compiler_bin
    for source in (target,driver):
        result=_invoke([compiler,f'-std={std}','-fsyntax-only',str(source)],target.parent,timeout_s,os.environ.copy())
        if result['timed_out'] or result['exit_code']!=0:
            return False,result
    return True,None


def check_sink_reachability(target_source, *, target_filename, target_function, sink_line,
                            params, std, tool, unwind_bound=12, timeout_s=20,
                            sanitizer_flags=None) -> dict:
    lines=target_source.splitlines(keepends=True)
    if not 1<=sink_line<=len(lines):
        return {'reachable':False,'reason':'invalid_sink_line_for_reachability'}
    probed=''.join(lines[:sink_line-1]+['assert(0 && "vr_sink_reachable_probe");\n']+lines[sink_line-1:])
    with tempfile.TemporaryDirectory(dir=TMP_ROOT) as directory:
        root=Path(directory); target=root/target_filename
        target.write_text(probed)
        (root/'bmc_intrinsics.h').write_text(_BMC_INTRINSICS)
        driver=root/('driver_bmc.cpp' if std.startswith('c++') else 'driver_bmc.c')
        driver.write_text(build_bmc_driver(target_filename,target_function=target_function,
                                           params=params,std=std,include_assert=True))
        compiler=get_language_profile('c++' if std.startswith('c++') else 'c',std).compiler_bin
        syntax=_invoke([compiler,f'-std={std}','-fsyntax-only',str(driver)],root,timeout_s,os.environ.copy())
        if syntax['timed_out'] or syntax['exit_code']!=0:
            return {'reachable':False,'reason':'invalid_sink_line_for_reachability','syntax':syntax}
        binary,flags,command=_bmc_command(tool,driver,std,unwind_bound,sanitizer_flags=sanitizer_flags)
        if binary is None:
            return {'reachable':False,'reason':'tool_binary_missing'}
        env=os.environ.copy()
        if tool=='bmc_cbmc' and get_cbmc_ld_library_path():
            env['LD_LIBRARY_PATH']=get_cbmc_ld_library_path()+(':'+env['LD_LIBRARY_PATH'] if env.get('LD_LIBRARY_PATH') else '')
        raw=_invoke(command,root,timeout_s,env)
        output=raw['stdout']+'\n'+raw['stderr']
        failures=parse_cbmc_output(output) if tool=='bmc_cbmc' else parse_esbmc_output(output)
        found=any('vr_sink_reachable_probe' in f['description'] and not f['is_unwinding']
                  and _file_matches(f['file_name'],target_filename)
                  and _function_matches(f['function_name'],target_function) for f in failures)
        return {'reachable':found,'reason':None if found else 'vacuous_unreachable_sink',
                'probe_failures':failures,'raw':raw}


def _run_fuzz(root, target_filename, target_function, sink_line, params, std, origin,
              timeout_s, fuzz_seconds, *, sanitizer_flags=None):
    method='fuzz_libfuzzer_asan_ubsan'
    driver=root/('driver_fuzz.cpp' if std.startswith('c++') else 'driver_fuzz.c')
    driver.write_text(build_fuzz_driver(target_filename,target_function=target_function,params=params,std=std))
    compiler=get_language_profile('c++' if std.startswith('c++') else 'c',std).compiler_bin
    flags=[f'-std={std}']+(['-D_GLIBCXX_ASSERTIONS'] if std.startswith('c++') else [])+list(_FUZZ_CHECKS)
    observed=sanitizer_flags or ()
    if any('unsigned-integer-overflow' in str(flag) for flag in observed):
        flags.append('-fsanitize=unsigned-integer-overflow')
    if any('-ftrivial-auto-var-init=pattern' in str(flag) for flag in observed):
        flags.append('-ftrivial-auto-var-init=pattern')
    flags=list(dict.fromkeys(flags))
    binary=root/'fuzz'
    build=_invoke([compiler,*flags,str(driver),'-o',str(binary)],root,timeout_s,os.environ.copy())
    if build['timed_out']:
        parsed={'execution_status':'timeout','outcome':'undetermined','abstention_reason':'fuzz_build_timeout'}
        return _record(method,origin,std,timeout_s,flags,parsed,[build])
    if build['exit_code']!=0:
        parsed=parse_libfuzzer_output(build['exit_code'],build['stdout'],build['stderr'],
                                    target_function=target_function,sink_line=sink_line,
                                    target_filename=target_filename,build_error=True)
        return _record(method,origin,std,timeout_s,flags,parsed,[build])
    args=[f'-max_total_time={fuzz_seconds}','-rss_limit_mb=1024','-max_len=64','-artifact_prefix=./']
    env=os.environ.copy(); env['ASAN_OPTIONS']=_ASAN_OPTIONS; env['UBSAN_OPTIONS']=_UBSAN_OPTIONS
    run=_invoke([str(binary),*args],root,timeout_s,env)
    parsed=parse_libfuzzer_output(run['exit_code'],run['stdout'],run['stderr'],
                                 target_function=target_function,sink_line=sink_line,
                                 target_filename=target_filename,timed_out=run['timed_out'])
    return _record(method,origin,std,timeout_s,flags+args,parsed,[build,run])



def _align_fault_property(row, expected):
    if expected is None or row['outcome']!='counterexample_found':
        return
    actual=row.get('fault_properties') or [row.get('fault_property','assertion_or_other')]
    if not any(fault_properties_compatible(expected,property_name) for property_name in actual):
        row['execution_status']='invalid_witness_setup'
        row['outcome']='undetermined'
        row['abstention_reason']='fault_property_mismatch'


def verify_counterfactual_witness(source: str, *, target_function: str, sink_line: int,
                                  params: list[dict], language: str = 'c', std: str = 'c11',
                                  origin: str = 'counterfactual_witness', unwind_bound: int = 12,
                                  timeout_s: int = 20, fuzz_seconds: int = 3,
                                  enable_fuzz_fallback: bool = True,
                                  expected_fault_property: str | None = None,
                                  sanitizer_flags=None) -> dict:
    validate_witness_source_hygiene(source)
    if expected_fault_property is not None:
        fault_properties_compatible(expected_fault_property,expected_fault_property)
    if not isinstance(sink_line,int) or not 1<=sink_line<=len(source.splitlines()):
        raise ValueError('invalid_sink_line')
    profile=get_language_profile(language,std)
    target_filename='target'+profile.ext
    _check_driver_inputs(target_filename,target_function,params,std)
    reachability_by_method={}
    with tempfile.TemporaryDirectory(dir=TMP_ROOT) as directory:
        root=Path(directory); target=root/target_filename
        target.write_text(source)
        (root/'bmc_intrinsics.h').write_text(_BMC_INTRINSICS)
        bmc_driver=root/('driver_bmc.cpp' if std.startswith('c++') else 'driver_bmc.c')
        bmc_driver.write_text(build_bmc_driver(target_filename,target_function=target_function,
                                               params=params,std=std))
        valid,syntax=_syntax_check(target,bmc_driver,std,timeout_s)
        if not valid:
            result=fuse_evidences([],language=language,std=std,origin=origin)
            result['abstention_reason']='syntax_check_failed'
            result['syntax_error']=syntax
            result['reachability']={'reachable':None,'by_method':{}}
            return result
        methods=['bmc_cbmc','bmc_esbmc'] if profile.language=='c' else ['bmc_esbmc']
        evidences=[]
        for method in methods:
            row=_run_bmc(method,bmc_driver,std,origin,target_function,sink_line,target_filename,
                         unwind_bound,timeout_s,sanitizer_flags=sanitizer_flags)
            _align_fault_property(row,expected_fault_property)
            if row['outcome']=='verified_within_bound':
                reach=check_sink_reachability(source,target_filename=target_filename,
                                              target_function=target_function,sink_line=sink_line,
                                              params=params,std=std,tool=method,
                                              unwind_bound=unwind_bound,timeout_s=timeout_s,
                                              sanitizer_flags=sanitizer_flags)
                reachability_by_method[method]=reach
                if not reach['reachable']:
                    row['execution_status']='vacuous_unreachable_sink'
                    row['outcome']='undetermined'
                    row['abstention_reason']=reach['reason']
            evidences.append(row)
        if (enable_fuzz_fallback and all(row['outcome']=='undetermined' for row in evidences)
                and not any(row['execution_status'] in ('vacuous_unreachable_sink','invalid_witness_setup') for row in evidences)):
            fuzz_row=_run_fuzz(root,target_filename,target_function,sink_line,params,std,
                               origin,timeout_s,fuzz_seconds,sanitizer_flags=sanitizer_flags)
            _align_fault_property(fuzz_row,expected_fault_property)
            evidences.append(fuzz_row)
        result=fuse_evidences(evidences,language=language,std=std,origin=origin)
        result['reachability']={'reachable':all(v['reachable'] for v in reachability_by_method.values())
                                if reachability_by_method else None,
                                'by_method':reachability_by_method}
        return result
