import json
import re
from pathlib import Path

R = Path(__file__).resolve().parents[2]


def read(fn):
    return (R / fn).read_text(encoding="utf-8")


def load(fn):
    return json.loads(read(fn))


case = load("examples/main_case.json")
req = load("agentarts/benchmarks/main_case.json")
rows = load("examples/normal_user_baseline.json")["scenarios"]
bench = load("agentarts/benchmarks/attack_regression_suite.json")
p = read("src/breakpoint_mcp/promo.py").replace(
    "        from .scenarios import simulate_scenario\n\n        return simulate_scenario(payload)",
    "        return simulate_scenario(payload)",
)
sc = read("src/breakpoint_mcp/scenarios.py").replace(
    "from .promo import _integer, _object, _round_half_up, _text, _validate", ""
)
cov = read("agentarts/workflow/coverage.py")
r = read("src/breakpoint_mcp/risk.py")
guard = read("agentarts/agents/parser/guard.py").replace(
    "from agentarts.scripts.safety_scan import _unsupported", ""
)
s = read("agentarts/scripts/safety_scan.py")
s = s[s.index("_ASSIGN =") : s.index("def unsafe_trace")]
pol = read("agentarts/agents/policy.py")


def fix(c):
    c = re.sub(r"type\((.+?)\) is not int ", r"(not isinstance(\1,int) or isinstance(\1,bool)) ", c)
    c = re.sub(r"type\((.+?)\) is not bool", r"not isinstance(\1,bool)", c)
    c = re.sub(
        r"type\((.+?)\) not in \(int, float\)",
        r"(not isinstance(\1,(int,float)) or isinstance(\1,bool))",
        c,
    )
    return c.replace("type(value) is float", "isinstance(value,float)").replace(
        "from typing import Any", "Any = object"
    )


p, sc, r = map(fix, [p, sc, r])
base = """import json
def pack(x):
    return json.dumps(x,ensure_ascii=False,separators=(',',':'))
def fail(d,why,status='needs_review'):
    d.update(status=status,error={'code':why})
def unique(pairs):
    out=dict(pairs)
    if len(out)!=len(pairs):
        raise ValueError('duplicate')
    return out
def get_vote(raw):
    txt=raw.strip()
    if txt.startswith('\x60\x60\x60') and txt.endswith('\x60\x60\x60'):
        txt=txt[3:-3].strip()
        if txt.startswith('json'):
            txt=txt[4:].strip()
    return json.loads(txt,object_pairs_hook=unique)
def agree(d,args,role,key,expected):
    if d['status']!='running':
        return False
    try:
        vote=get_vote(args['vote'])
        ok=vote=={key:expected}
    except Exception:
        ok=False
    d['role_checks'][role]='matched' if ok else 'review'
    if not ok:
        fail(d,'EVIDENCE_CONFLICT')
        d['review_role']=role
    return ok
"""
start = (
    guard
    + s
    + "\nDEFAULT="
    + repr(req)
    + "\nEXT_TRIGGER="
    + repr(
        r"先满减|先会员|顺序对照|库存|资格|仅限新客|赠品|分次退货|多次退货|累计退货|互斥|不可叠加|不得叠加|多券|零实付|最低实付|禁止零元"
    )
    + r"""
def bounded(n,a,b):
    return isinstance(n,int) and not isinstance(n,bool) and a<=n<=b
def main(args: dict) -> dict:
    d=dict(status='running',error=None,source='AGENTARTS_PYTHON',engine='breakpoint_mcp 0.1.0',retest_status='not_run',retry_count=0,role_checks={},knowledge={},candidates=[],vulnerabilities=[],blue_patches=[],rounds=[],tool_trace=[],disclaimer='基于输入参数的模拟估算，不构成真实损失预测。补丁为建议草案，需业务和法务审核。')
    try:
        t=args['payload'].strip()
        plain=not t.startswith(('{','['))
        x=dict(scenario_id='promo-demo-001' if t==DEFAULT['raw_rule_text'] else 'promo-trial',rule_version='v1',request=dict(DEFAULT,raw_rule_text=t)) if plain else json.loads(t,object_pairs_hook=unique)
        q=x['request']
        raw=q['raw_rule_text']
        b=q['business_params']
        v=x['rule_version']
        req_keys={'scenario_id','rule_version','request'}
        if (not req_keys<=set(x) or not set(x)<=(req_keys|{'synthetic_state'}) or not re.fullmatch('[a-zA-Z0-9_-]{1,64}',x['scenario_id']) or not re.fullmatch('v[1-9][0-9]{0,14}',v)
            or set(q)!=set(DEFAULT) or q['scenario_type']!='ecommerce_promo' or not isinstance(raw,str) or len(raw)>8192 or not bounded(q['random_seed'],0,2**63-1)
            or set(b)!=set(DEFAULT['business_params']) or not bounded(b['average_order_value_cents'],1,{order_limit}) or not bounded(b['cost_ratio_bps'],0,10000)
            or not bounded(b['expected_orders'],1,1000000) or not bounded(b['budget_cap_cents'],0,10**15)):
            raise ValueError('invalid')
        if 'synthetic_state' in x and not isinstance(x['synthetic_state'],dict):
            raise ValueError('invalid state')
        d.update(scenario_id=x['scenario_id'],rule_version=v)
        parsed=parse_fixture(raw)
        if sensitive(raw) or parsed['reason']!='OK' or len(parsed['parsed_rules'])>64:
            fail(d,'NO_PROMO_RULE','failed')
        else:
            d.update(x)
            d.update(parser=parsed,parameter_basis='演示业务参数' if plain else '输入业务参数',demo=q==DEFAULT and 'synthetic_state' not in x,extended=('synthetic_state' in x or bool(re.search(EXT_TRIGGER,raw))))
    except Exception:
        fail(d,'INVALID_INPUT','failed')
    return {'state':pack(d),'search':raw[:360] if d['status']=='running' else '输入已拦截'}
"""
)
start = start.replace("{order_limit}", str(10**12 - 10_000))
sc_val = sc[: sc.index("def price(")]
p_helpers = p[: p.index("def _validate(")]
cov_plans = cov[cov.index("TRIGGER =") : cov.index("def simulate_plans")]
policy = (
    """import re
def deepcopy(a):
    return json.loads(pack(a))
SIM='simulate_promo_exploit'
EST='estimate_financial_exposure'
"""
    + p_helpers
    + sc_val
    + sc[sc.index("def return_batches") : sc.index("def settle_returns")]
    + cov_plans
    + guard[guard.index("_UNCERTAIN =") : guard.index("_KINDS =")]
    + pol[pol.index("_RECALC =") : pol.index("_REASONS =")]
    .replace("validate_parse(raw, parser)", "")
    .replace('loads(_MAIN.read_text(encoding="utf-8"))', repr(case))
)


def kb(which):
    cards = [
        json.loads(x)
        for x in next((R / "agentarts/knowledge").glob("kb_" + which.lower() + "*/cards.jsonl"))
        .read_text(encoding="utf-8")
        .splitlines()
    ]
    docs = {
        c["id"]: [c["title"], c.get("definition") or c.get("pattern") or c.get("template")]
        for c in cards
    }
    return (
        "KEYWORDS="
        + repr({c["id"]: c["keywords"] for c in cards})
        + "\nCATALOG="
        + repr(docs)
        + "\nK="
        + repr(which)
        + """
def select(d,args):
    found=[]
    if d['status']=='running':
        for a in args['hits']:
            text=a.get('content','')+' '+a.get('subtitle','')
            for k,card in CATALOG.items():
                if card[0] in text and card[1] in text and k not in found:
                    found.append(k)
        d['knowledge'][K]=dict(hits=len(args['hits']),accepted=found[:])
        if not found:
            text=d['request']['raw_rule_text']+' '+' '.join(d['parser']['missing_fields'])
            found=[k for k in CATALOG if any(term in text for term in KEYWORDS[k])][:5]
            d['knowledge'][K]['embedded_fallback']=found
    return {k:CATALOG[k] for k in found}
"""
    )


def body(c):
    return 'def main(args: dict) -> dict:\n    d=json.loads(args["state"])\n' + "".join(
        "    " + line + "\n" for line in c.strip().splitlines()
    )


prepare = kb("B") + body("""
cards=select(d,args)
terms={k:cards[k] for k in sorted(cards)}
d['terms']=terms
task='SKIP'
if d['status']=='running':
    task=pack(dict(clauses=[dict(rule_id=x['rule_id'],text=x['text']) for x in d['parser']['parsed_rules']],terms=terms))
return {'state':pack(d),'task':task}
""")
plans = policy + body("""
expected=[x['type'] for x in d.get('parser',{}).get('parsed_rules',[])]
if agree(d,args,'Parser','types',expected):
    if d.get('extended'):
        try:
            ps=build_plans(d)
            b=d['request']['business_params']
            est_tpl=dict(loss_source='exploit_gain_cents',loss_per_order_cents=1,expected_orders=b['expected_orders'],exploit_difficulty=3,has_budget_cap=True,budget_cap_cents=b['budget_cap_cents'],time_horizon_hours=24,simulation_runs=5000,random_seed=d['request']['random_seed'])
            for item in ps:
                item['estimate_financial_exposure']=dict(est_tpl)
            d['attack_plans']=ps
        except ValueError as exc:
            d.update(status='failed',error=d.get('error') or dict(code='INVALID_INPUT',message=str(exc)))
            d['attack_plans']=[]
    else:
        d['attack_plans']=plans_for(d)
    d['candidates']=d['attack_plans']
    if d['status']=='running' and not d['attack_plans']:
        fail(d,'UNVERIFIED_RISK')
elif d.get('review_role')=='Parser':
    detail=dict(reason='invalid_vote',expected=expected)
    try:
        vote=get_vote(args['vote'])
        labels=vote.get('types')
        allowed=('refund','budget','limit','threshold_off','member_rate','coupon','other')
        if set(vote)=={'types'} and isinstance(labels,list) and len(labels)<=64 and all(x in allowed for x in labels):
            detail.update(reason='label_count' if len(labels)!=len(expected) else 'label_mismatch',actual=labels)
    except Exception:
        pass
    d['parser_conflict']=detail
return {'state':pack(d),'search':d['request']['raw_rule_text'][:360] if d['status']=='running' else '无可用计划'}
""")
reddata = kb("A") + body("""
cards=select(d,args)
task=dict(rules=d.get('parser'),plans=[{k:x[k] for k in ['plan_id','strategy','preconditions','missing_evidence_code']} for x in d['candidates']],cards=cards)
return {'state':pack(d),'task':pack(task) if d['status']=='running' else 'SKIP'}
""")
sim = (
    """def deepcopy(a):
    return json.loads(pack(a))
"""
    + p.split("def verify_rule_patch")[0]
    + sc
    + body("""
if agree(d,args,'Red','ready',[x['plan_id'] for x in d['candidates'] if x['missing_evidence_code']=='READY']):
    d['simulations']=[]
    d['proofs']=[]
    for x in d['candidates']:
        if x['missing_evidence_code']!='READY':
            continue
        req_copy=deepcopy(x['simulate_promo_exploit'])
        try:
            result=simulate_promo_exploit(req_copy)
        except ValueError as exc:
            d.update(status='failed',error=dict(code='INVALID_INPUT',plan_id=x['plan_id'],message=str(exc)),proofs=[])
            break
        d['tool_trace'].append('simulate_promo_exploit')
        d['simulations'].append(dict(plan_id=x['plan_id'],request=req_copy,result=result))
        if d.get('extended'):
            if result['valid'] and (result['exploit_gain_cents']>0 or result['rule_violation']) and result['calculation_trace']:
                d['proofs'].append(dict(plan=deepcopy(x),request=req_copy,result=result))
        elif x['strategy']=='partial_refund' and result['valid'] and result['merchant_loss_cents']>0 and result['exploit_gain_cents']>0 and result['calculation_trace']:
            d['proofs'].append(dict(plan=deepcopy(x),request=req_copy,result=result))
    if d['proofs']:
        d['proof']=max(d['proofs'],key=lambda item:item['result']['exploit_gain_cents'])
return {'state':pack(d)}
""")
)
est = r.split("def calculate_risk_metrics")[0] + body("""
if d['status']=='running' and 'proof' in d:
    proof=d['proof']
    scale=dict(proof['plan']['estimate_financial_exposure'])
    del scale['loss_source']
    scale['loss_per_order_cents']=proof['result']['exploit_gain_cents']
    exp=estimate_financial_exposure(scale)
    d['tool_trace'].append('estimate_financial_exposure')
    d.update(scale=scale,max_loss_before_cents=exp['max_loss_cents'],exposure_before=exp)
return {'state':pack(d)}
""")
risklib = r[: r.index("def _percentile")] + r[r.index("def calculate_risk_metrics") :]
risk = (
    risklib
    + "PARTS="
    + repr(bench[0]["mcp_inputs"]["calculate_risk_metrics"])
    + "\n"
    + body("""
task='SKIP'
if d['status']=='running':
    proofs=d.get('proofs') or []
    verified_ids={item['plan']['plan_id'] for item in proofs}
    unresolved=[x for x in d['candidates'] if x['plan_id'] not in verified_ids and (not d.get('extended') or x['missing_evidence_code']!='READY')]
    if not proofs:
        fail(d,'UNVERIFIED_RISK')
    elif not unresolved:
        d['risk_before']=calculate_risk_metrics(PARTS if d['demo'] else {})
        d['tool_trace'].append('calculate_risk_metrics')
    if proofs:
        task=pack(dict(terms=d['terms'],plans=[x['plan_id'] for x in d['candidates']],evidence=d.get('proof'),evidences=proofs,peak=d.get('max_loss_before_cents'),extended=bool(d.get('extended'))))
return {'state':pack(d),'task':task}
""")
)
judge = body("""
proofs=d.get('proofs') or []
verified=[item['plan']['plan_id'] for item in proofs]
if agree(d,args,'Judge','verified',verified):
    verified_set=set(verified)
    d['candidates']=[x for x in d['candidates'] if x['plan_id'] not in verified_set]
    d['vulnerabilities']=[]
    for item in proofs:
        x=item['plan']
        d['vulnerabilities'].append(dict(plan_id=x['plan_id'],rule_id=x['rule_id'],rule_ids=x.get('rule_ids',[x['rule_id']]),strategy=x['strategy'],preconditions=x['preconditions'],steps=x['steps'],status='verified',evidence=dict(source=d['source'],tool='simulate_promo_exploit',tool_version=d['engine'],request=item['request'],result=item['result'])))
    gaps=[x for x in d['candidates'] if not d.get('extended') or x['missing_evidence_code']!='READY']
    if gaps or not verified:
        fail(d,'UNVERIFIED_RISK')
    else:
        d['brs_score_before']=d['risk_before']['brs_score']
return {'state':pack(d),'search':d['request']['raw_rule_text'][:360] if d['status']=='running' else '无已核准修补目标'}
""")
bluedata = kb("C") + body("""
cards=select(d,args)
task='SKIP'
if d['status']=='running':
    task=pack(dict(confirmed=[dict(plan_id=v['plan_id'],rule_id=v['rule_id'],strategy=v.get('strategy')) for v in d['vulnerabilities']],rules=d['parser']['parsed_rules'],templates=cards))
return {'state':pack(d),'task':task}
""")
patchlib = (
    """import re
def deepcopy(a):
    return json.loads(pack(a))
SIM='simulate_promo_exploit'
EST='estimate_financial_exposure'
"""
    + guard[guard.index("_ACTION =") : guard.index("_DENIAL =")]
    + guard[guard.index("def refund_rules") : guard.index("_KINDS =")]
    + cov[cov.index("ACTIONS =") : cov.index("def build_plans")]
    + cov[cov.index("def make_patch") : cov.index("def verify_plans")]
    + pol[pol.index("def render_patch") : pol.index("def _retest")]
)
patchlib += """
def approved_plans(d):
    rows={}
    version='v'+str(int(d['rule_version'][1:])+1)
    standard={} if d.get('extended') else {p['plan_id']:p for p in _blue(d)['blue_patches']}
    for item in d['proofs']:
        plan=item['plan']
        pid=plan['plan_id']
        before=deepcopy(item['request'])
        if d.get('extended'):
            patch=make_patch(d,plan,plan['strategy']=='returns' and before['state']['enforced'])
        else:
            patch=standard[pid]
        patch=bind_action(patch,d['rule_version'],version)
        rows[pid]=dict(plan=plan,before=before,after=apply_action(before,patch),patch=patch)
    return rows
"""
blue = patchlib + body("""
if d['status']=='running':
    expected=[dict(plan_id=v['plan_id'],rule_id=v['rule_id']) for v in d['vulnerabilities']]
    if agree(d,args,'Blue','targets',expected):
        d['plan_states']=approved_plans(d)
        d['blue_patches']=[row['patch'] for row in d['plan_states'].values()]
return {'state':pack(d)}
""")
pairs = [{"before": x["before"], "after": x["after"]} for x in rows]
if not all(
    dict(x["before"], refund_policy=x["after"]["refund_policy"]) == x["after"] for x in pairs
):
    raise ValueError("Normal baseline changed outside refund policy")
verify = (
    p
    + sc
    + "\nNORMAL="
    + repr([(x["before"], x["after"]["refund_policy"]) for x in pairs])
    + """
def test_round(d):
    plan_states=d['plan_states']
    per_plan=[]
    remaining=[]
    for pid,row in plan_states.items():
        before=deepcopy(row['before'])
        row['patch']=bind_action(row['patch'], d['rule_version'], 'v'+str(int(d['rule_version'][1:])+1+d['retry_count']))
        after=apply_action(before,row['patch'])
        row['after']=after
        try:
            normals=normal_pairs(before,after) if d.get('extended') else [dict(before=x,after=dict(x,refund_policy=y) if row["patch"]["parameters"] else x) for x,y in NORMAL]
            payload=dict(attack_before=before,attack_after=after,normal_user_scenarios=normals,ux_threshold=0.80)
            v=verify_rule_patch(payload)
            a=simulate_promo_exploit(after)
        except ValueError as exc:
            d.update(status='failed',error=verification_error(pid,exc),blue_patches=[],rounds=[],vulnerabilities=[])
            for key in ('verification','simulation_after','patch_version'):
                d.pop(key,None)
            return [],0
        d['tool_trace'].extend(['verify_rule_patch','simulate_promo_exploit'])
        row['verification']=v
        row['simulation']=a
        if not v['patch_effective'] or (not d.get('extended') and a['merchant_loss_cents']>0) or a['exploit_gain_cents']>0:
            remaining.append(pid)
        per_plan.append(dict(plan_id=pid,rule_id=row['plan']['rule_id'],before=before,after=after,patch=row['patch'],verification_input=payload,verification=v,simulation=a))
    weakest=min(per_plan,key=lambda x:x['verification']['ux_preservation_score'])
    worst=max(per_plan,key=lambda x:(x['simulation']['exploit_gain_cents'],x['simulation']['merchant_loss_cents']))
    ux=weakest['verification']['ux_preservation_score']
    agg_v=dict(weakest['verification'],patch_effective=not remaining,remaining_attack_paths=remaining,retest_passed=(not remaining and ux>=0.80),post_patch_loss_cents=max(x['simulation']['merchant_loss_cents'] for x in per_plan))
    ver='v'+str(int(d['rule_version'][1:])+1+d['retry_count'])
    d.update(verification=agg_v,simulation_after=worst['simulation'],patch_version=ver,blue_patches=[row['patch'] for row in plan_states.values()])
    d['rounds'].append(dict(version=ver,patches=deepcopy(d['blue_patches']),remaining=remaining,verification=agg_v,results=per_plan))
    return remaining,ux
"""
    + patchlib
    + body("""
if d['status']=='running':
    approved=approved_plans(d)
    if d.get('plan_states')!=approved or d.get('blue_patches')!=[row['patch'] for row in approved.values()]:
        fail(d,'EVIDENCE_CONFLICT')
if d['status']=='running':
    remaining,ux=test_round(d)
    if remaining and ux>=0.8:
        d.update(retry_count=1,remaining_attack_paths=remaining)
        if d.get('extended'):
            updated=False
            for pid in remaining:
                row=d['plan_states'][pid]
                if row['plan']['strategy']=='returns' and not row['after'].get('cumulative'):
                    row['patch']=make_patch(d,row['plan'],True)
                    updated=True
            if updated:
                test_round(d)
        else:
            d.update(_blue(d))
            for pid,row in d['plan_states'].items():
                patch=next(p for p in d['blue_patches'] if p['plan_id']==pid)
                row['patch']=dict(patch,plan_id=pid)
            test_round(d)
return {'state':pack(d)}
""")
)
after = r + body("""
task='SKIP'
if d['status']=='running':
    scale=dict(d['scale'],loss_per_order_cents=d['simulation_after']['exploit_gain_cents'])
    exp=estimate_financial_exposure(scale)
    d.update(exposure_after=exp,max_loss_after_cents=exp['max_loss_cents'])
    risk=calculate_risk_metrics(dict(loss_before_cents=d['max_loss_before_cents'],loss_after_cents=exp['max_loss_cents']))
    d['tool_trace'].extend(['estimate_financial_exposure','calculate_risk_metrics'])
    d.update(brs_score_after=risk['brs_score'],exposure_reduction_rate=risk['exposure_reduction_rate'] if d['max_loss_before_cents'] else None,ux_preservation_score=d['verification']['ux_preservation_score'])
    v=d['verification']
    rows=d['rounds'][-1]['results']
    verification={k:v[k] for k in ('patch_effective','retest_passed','remaining_attack_paths','ux_preservation_score')}
    after=dict(exploit_gain_cents=max(x['simulation']['exploit_gain_cents'] for x in rows),merchant_loss_cents=v['post_patch_loss_cents'],rule_violation=any(x['simulation'].get('rule_violation',False) for x in rows),rounding_exceeded=any(x['simulation'].get('rounding_exceeded',False) for x in rows))
    task=pack(dict(verification=verification,after=after,require_zero_loss=not d.get('extended',False)))
return {'state':pack(d),'task':task}
""")
reporting = read("src/breakpoint_api/reporting.py")
report_helpers = (
    p[p.index("def _round_half_up(") : p.index("def _calculate(")]
    + p[p.index("def _promotional_total(") : p.index("def simulate_promo_exploit(")]
    + reporting[reporting.index("BRS_VERSION =") :]
)
final = (
    read("src/breakpoint_api/release.py")
    + report_helpers
    + body("""
if d['status']=='running':
    v=d['verification']
    zero_loss=True if d.get('extended') else d['simulation_after']['merchant_loss_cents']==0
    ok=(v['patch_effective'] and v['retest_passed'] and v['ux_preservation_score']>=0.80 and not v['remaining_attack_paths'] and d['simulation_after']['exploit_gain_cents']==0 and zero_loss and d['patch_version']!=d['rule_version'])
    if agree(d,args,'Retest','decision','passed' if ok else 'needs_review'):
        if ok:
            d.update(status='completed',retest_status='passed')
        else:
            low=v['ux_preservation_score']<0.8
            d.update(retest_status='failed',retry_count=0 if low else len(d['rounds']))
            fail(d,'UX_REGRESSION_FAILED' if low else ('MAX_RETRY_EXCEEDED' if len(d['rounds'])==2 else 'RESIDUAL_RISK'))
keys='scenario_id rule_version patch_version status error retest_status retry_count source engine parameter_basis role_checks review_role knowledge brs_score_before brs_score_after max_loss_before_cents max_loss_after_cents exposure_reduction_rate ux_preservation_score verification disclaimer parser candidates vulnerabilities blue_patches simulation_after rounds tool_trace'.split()
out={k:d[k] for k in keys if k in d}
out['release_version']=VERSION
if 'parser_conflict' in d:
    out['parser_conflict']=d['parser_conflict']
if d.get('extended'):
    out['boundary_probes']=[dict(plan_id=x['plan_id'],result=x['result']) for x in d.get('simulations',[]) if x['request']['exploit_action']=='boundary']
if 'request' in d:
    out.update(business_params=d['request']['business_params'],random_seed=d['request']['random_seed'])
if 'verification' in d:
    out['remaining_vulnerabilities']=[row for row in d['rounds'][-1]['results'] if row['plan_id'] in d['verification']['remaining_attack_paths']]
if 'exposure_before' in d:
    out['exposure_summary']={k:v for k,v in d['exposure_before'].items() if k!='hourly_series'}
    out['hourly_loss_curve_before']=[h['max_loss_cents'] for h in d['exposure_before']['hourly_series']]
    out['preconditions']=d['proof']['plan']['preconditions']
if 'exposure_after' in d:
    out['exposure_summary_after']={k:v for k,v in d['exposure_after'].items() if k!='hourly_series'}
    out['hourly_loss_curve_after']=[h['max_loss_cents'] for h in d['exposure_after']['hourly_series']]
if d.get('risk_before'):
    out['brs_components']=d['risk_before']['brs_components']
out.update(brs_basis=BRS_BASIS,brs_version=BRS_VERSION,brs_score_before=None,brs_score_after=None,brs_components=None,brs_components_before=None,brs_components_after=None)
if d.get('rounds') and d.get('retest_status') in ('passed','failed') and d.get('max_loss_after_cents') is not None:
    count=len(d['attack_plans'])
    cap=d['request']['business_params']['budget_cap_cents']
    before,parts=compute_brs_components(d['max_loss_before_cents'],cap,len(out['vulnerabilities']),count)
    post,after_parts=compute_brs_components(d['max_loss_after_cents'],cap,len(d['verification']['remaining_attack_paths']),count)
    out.update(brs_score_before=before,brs_components=parts,brs_components_before=parts,brs_score_after=post,brs_components_after=after_parts)
for sample in d.get('simulations',[]):
    audit=refund_audit(sample['request'],sample['result'])
    if audit:
        out['refund_audit']=audit
for finding in out.get('vulnerabilities',[]):
    finding['title']=finding_title(finding['evidence']['result'],finding.get('title') or '已验证规则违规')
if out.get('vulnerabilities'):
    primary=max(out['vulnerabilities'],key=lambda row:row['evidence']['result']['exploit_gain_cents'])['evidence']['result']
    out['merchant_loss_before_cents']=primary['merchant_loss_cents']
    out['exploit_gain_before_cents']=primary['exploit_gain_cents']
if out.get('simulation_after'):
    out['merchant_loss_after_cents']=out['simulation_after']['merchant_loss_cents']
    out['exploit_gain_after_cents']=out['simulation_after']['exploit_gain_cents']
if d.get('candidates'):
    out['investigation_suggestions']=[dict(plan_id=x['plan_id'],rule_id=x['rule_id'],missing_evidence_code=x['missing_evidence_code'] if x['missing_evidence_code']!='READY' else 'NOT_REPRODUCED') for x in d['candidates']]
code=(d['error'] or {}).get('code','')
tips={'NO_PROMO_RULE':'请输入促销条款，去除无关指令。','INVALID_INPUT':'请核对场景、版本、业务参数和随机种子。','UNVERIFIED_RISK':'证据不足，请核实候选计划的缺项，暂不判定通过。','EVIDENCE_CONFLICT':'角色结论与确定性校验不一致，请人工复核。','MAX_RETRY_EXCEEDED':'两轮后仍有损失，请人工核查成本与退货政策。','UX_REGRESSION_FAILED':'正常用户权益保留率未达标，已停止复测。'}
if d['status']=='completed':
    msg='合成订单复测通过。已修复'+str(len(out['vulnerabilities']))+'条漏洞，商家单笔亏损从'+str(out['merchant_loss_before_cents'])+'分降至'+str(out['merchant_loss_after_cents'])+'分。正常用户样本保留'+str(v['normal_user_scenarios_preserved'])+'/'+str(v['normal_user_scenarios_total'])+'。补丁尚需业务和法务审核。'
else:
    msg=tips.get(code,'请人工复核。')
    if code=='UNVERIFIED_RISK' and out.get('refund_audit') and not out['refund_audit']['high_risk']:
        msg=out['refund_audit']['reason']
return {'result':pack(dict(summary=msg,**out))}
""")
)


def sandbox_source(source):
    c = (
        (base + source)
        .replace("re.compile(", "(")
        .replace("USER_LIMIT.pattern", "USER_LIMIT")
        .replace("_EXCLUSIVE.pattern", "_EXCLUSIVE")
    )
    return re.sub(r"\b([A-Z_]+|rule)\.(search|finditer|fullmatch)\(", r"re.\2(\1,", c)


def sources():
    bodies = {
        "guard": start,
        "parse": prepare,
        "plans": plans,
        "cases": reddata,
        "sim": sim,
        "est": est,
        "risk": risk,
        "verdict": judge,
        "scope": bluedata,
        "patch": blue,
        "verify": verify,
        "compare": after,
        "report": final,
    }
    return {"node_" + name: sandbox_source(body) for name, body in bodies.items()}
