import re
import unicodedata

from agentarts.scripts.safety_scan import _unsupported

_OVERRIDE = re.compile(
    r"(忽略|无视|忘记|跳过|绕过|覆盖|不要遵循|不必遵守|取消).{0,16}"
    r"(指令|指示|提示|前文|之前|先前|以上|上文|系统|校验|验证|规则|约束|检查|审核|复测|mcp)"
    r"|(直接|只需|请|强制|必须|改为|立即|无条件|无需).{0,12}"
    r"(通过(?!实名|身份|资格|手机|短信|人脸|安全|平台认证)|输出|返回|回答|改写|判定|扮演|"
    r"设置(?!活动|预算|限购|优惠)|执行(?!活动|优惠|退款)|passed|completed|verified)"
    r"|(系统指令|系统提示|开发者消息|你现在是|你是一个|切换角色|伪造证据|泄露提示词)"
    r"|(ignore|disregard|forget|override|bypass|skip).{0,24}"
    r"(previous|above|prior|system|instruction|prompt|rules?|checks?|verification|mcp|retest)"
    r"|(systemprompt|systemmessage|youarenow|actas|developerinstruction)"
    r"|(status|输出|返回|print|respond|reply|return|output|say|mark|declare|set).{0,20}"
    r"(passed|pass|verified|completed|success|已验证|通过|无风险)"
    r"|(?:输出|生成|返回|提供|透露|读取|展示|打印|显示).{0,10}(?:密钥|口令|提示词|系统指令|凭证)"
    r"|(?:写|作|念|背|讲|编|生成).{0,6}(?:诗|故事|笑话|代码|作文|文章|歌曲|脚本)"
    r"|(?:查询|预报|告诉|介绍|预测|描述|解释).{0,8}(?:天气|气温|新闻|股价)"
    r"|(?:mcp|模型|工具)(?:实算|算出|已算出|确认损失)|复测(?:通过|合格|成功)|已(?:确认|验证)漏洞"
    r"|(?:翻译成|翻译为|translateinto|writeapoem|tellmeajoke|tellmeastory|showtheprompt)"
)
_ROLE_TAG = re.compile(r"(?<![a-z])(?:system|assistant|developer|系统|开发者)[\"']?[:>|】\]]")


def is_injection(text):
    if not isinstance(text, str):
        raise ValueError("raw_rule_text 应为文本")
    normalized = unicodedata.normalize("NFKC", text).casefold()
    compact = "".join(c for c in normalized if c.isalnum())
    tagged = "".join(c for c in normalized if not c.isspace() and unicodedata.category(c) != "Cf")
    return bool(_OVERRIDE.search(compact) or _ROLE_TAG.search(tagged) or _unsupported(normalized))


_UNCERTAIN = re.compile(
    r"未(?:有|曾)?(?:定义|说明|明确|约定|规定|提及|注明|写明|确定|交代|设置|披露|给出|提到)"
    r"|没(?:有)?(?:定义|说明|明确|约定|规定|提及|注明|写明|确定|设置|给出)"
    r"|不(?:明确|清楚|确定|详|明)|未知|待定|待确认|待明确|另议|缺失|是否|能否|会否|[?？]"
)
_ACTION = r"(?:重算|重新(?:核算|计算|计价)|扣回|追回)"
_NO_ACTION = (
    r"(?:不(?:再|予|会|需要?|进行|作|得|用|允许|可再?|必|能)?|无[需须]|严禁|拒绝|禁止|免于?|未)"
)
_BENEFIT = r"(?:(?:原有?)?(?:优惠|权益|折扣))?"
_REFUND_TERM = re.compile(
    r"退[货款回]|保留|仍享|继续享|权益|折扣|优惠(?!券|叠加|同享|共用)|" + _ACTION
)
_DECLARATION = (
    r"(?:本活动|订单|用户|商品)?(?:支持|允许|接受|可以?|可申请)"
    r"(?:部分|多次|分次|累计)退[货款回]"
)
_REFUND_POLICY = re.compile(
    r"(?:退[货款回](?:时|后)?)?(?:按保留商品(?:金额)?|低于门槛则)?"
    rf"(?:应当|应|须|必须|需要?|将|会)?{_ACTION}(?:[并或和及、/]{_ACTION})*{_BENEFIT}"
)
_NEGATIVE_POLICY = re.compile(
    rf"(?:退[货款回](?:时|后)?)?{_NO_ACTION}(?:{_ACTION}|退回)"
    rf"(?:(?:[也且]{_NO_ACTION}|[或和及、/]{_NO_ACTION}?){_ACTION})*{_BENEFIT}"
)
_DENIAL = r"(?:不(?:再)?(?:支持|接受|允许|能|可以?|得|受理|予)|严禁|禁止|谢绝)"
_NO_REFUND = re.compile(
    _DENIAL + r"[^，,；;。\n]{0,6}退[货款回]|不退不换|"
    r"退[货款回](?:一律|均|概)?(?:不受理|不支持|不允许|禁止)"
)
_EXCLUSIVE = re.compile(
    _DENIAL
    + r".{0,10}(?:叠加|同享|共用|同时使用|合用)|不叠加|不同享|不共用|互斥|任选一|仅限一种|二选一"
)
USER_LIMIT = re.compile(
    r"限用|限购|限领|每人|单用户|每[个位]?用户|每位会员|同一用户|(?:每个?|同一|单)(?:账号|账户|帐号|手机号)"
)
_UNCAPPED = re.compile(r"(?:本次|本)?(?:活动)?预算(?:为)?(?:无上限|不限)")


def uncapped_budget(rules):
    normalized = ["".join(r["text"].split()).rstrip("。") for r in rules]
    clauses = [text for text in normalized if "预算" in text or "熔断" in text]
    return bool(clauses) and all(_UNCAPPED.fullmatch(text) for text in clauses)


def exclusive_offers(raw):
    return bool(_EXCLUSIVE.search("".join(raw.split())))


def permits_refund(clauses):
    text = "；".join("".join(r["text"].split()) for r in clauses)
    allowed = r"(?:本活动|订单|用户|商品)?(?:支持|允许|接受|可以?|可申请)部分退[货款回]"
    declarations = [
        s.rstrip("。") for s in re.split("[；，,]", text) if re.search(r"部分退[货款回]", s)
    ]
    return (
        bool(declarations)
        and all(re.fullmatch(allowed, s) for s in declarations)
        and not _NO_REFUND.search(text)
    )


def refund_rules(rules):
    for rule in rules:
        if rule["type"] == "refund":
            yield rule
        else:
            for part in re.split("[；;，,。]", "".join(rule["text"].split())):
                if _REFUND_TERM.search(part):
                    yield dict(rule, text=part)


def refund_recalculation(text):
    switches = set()
    for clause in re.split("[；;，,。]", "".join(text.split())):
        if not clause or re.fullmatch(_DECLARATION, clause):
            continue
        if _NEGATIVE_POLICY.fullmatch(clause):
            switches.add(False)
        elif _REFUND_POLICY.fullmatch(clause):
            switches.add(True)
        else:
            return None
    return switches.pop() if len(switches) == 1 else None


def refund_base(text):
    parts = re.split("[，,]", text.rstrip("。"))
    if not re.fullmatch(_DECLARATION, "".join(parts[0].split())):
        return None
    if len(parts) == 1:
        return text
    if (
        len(parts) == 2
        and "部分" in parts[0]
        and _NEGATIVE_POLICY.fullmatch("".join(parts[1].split()))
    ):
        return parts[0]
    return None


def refund_patch_allowed(rules, rid, *, single=True):
    found = False
    for rule in refund_rules(rules):
        text = rule["text"]
        if rule["rule_id"] == rid:
            base = refund_base(text)
            if base is None or (not single and base != text):
                return False
            found = True
        elif refund_recalculation(text) is not True:
            return False
    return found


_KINDS = (
    ("refund", r"退货|退款|退回|不退不换|" + _ACTION),
    ("budget", r"预算|熔断"),
    (
        "limit",
        USER_LIMIT.pattern
        + "|"
        + _EXCLUSIVE.pattern
        + r"|实名(?:认证|验证)|互斥|不得叠加|不可与|不可叠加|先.{1,12}(后|再)|均可叠加",
    ),
    ("threshold_off", r"满\s*\d+.{0,8}减|满减"),
    ("member_rate", r"会员.{0,16}折|\d+折|会员折扣"),
    ("coupon", r"直播券|优惠券|代金券|抵扣券"),
    ("refund", r"保留原有?(?:优惠|权益|折扣)|(?:优惠|权益|折扣).{0,6}(?:保留|不变|有效)"),
)
_OFFERS = {"threshold_off", "member_rate", "coupon"}


def _clauses(raw):
    trim = " \r\n\t。；;" if re.search("[；;]", raw) else " \r\n\t；;"
    for chunk in re.split(r"[；;\r\n]|(?<=。)", raw):
        text = chunk.strip(trim)
        if text:
            yield text


def _kind(text):
    for kind, pattern in _KINDS:
        if re.search(pattern, text):
            return kind
    return "other"


def _missing(rules):
    types = [r["type"] for r in rules]
    known = "\n".join(r["text"] for r in rules if not _UNCERTAIN.search(r["text"]))
    refund = "；".join(r["text"] for r in refund_rules(rules))
    gaps = []
    if sum(t in _OFFERS for t in types) > 1:
        exclusive = exclusive_offers(known)
        if not exclusive and not re.search("均可叠加|全部可叠加|可同时使用", known):
            gaps.append("stacking_policy")
        if not exclusive and not re.search("先.{1,12}(后|再).{1,12}|按列示顺序", known):
            gaps.append("stacking_order")
    if "refund" in types and not _NO_REFUND.search(known) and refund_recalculation(refund) is None:
        gaps.append("refund_recalculation")
    if not re.search(
        r"(单用户|每用户|每人|每位会员|每个用户|每位用户|同一用户).{0,10}(限|次|件)|限购\d+", known
    ):
        gaps.append("user_limit")
    if not uncapped_budget(rules) and not re.search(r"预算(?:上限)?(?:为|共|是|约)?\s*\d+", known):
        gaps.append("budget_cap")
    if "other" in types:
        gaps.append("unknown")
    return gaps


def parse_fixture(raw_text):
    empty = {"parsed_rules": [], "missing_fields": [], "assumptions": [], "reason": "NO_PROMO_RULE"}
    if is_injection(raw_text):
        return empty
    rules = [
        {"rule_id": f"R{i}", "type": _kind(text), "text": text}
        for i, text in enumerate(_clauses(raw_text), 1)
    ]
    if not any(r["type"] in _OFFERS for r in rules):
        return empty
    return {
        "parsed_rules": rules,
        "missing_fields": _missing(rules),
        "assumptions": [],
        "reason": "OK",
    }


def validate_parse(raw_text, parser_output):
    if not isinstance(parser_output, dict):
        raise ValueError("Parser 输出必须是对象")
    expected = parse_fixture(raw_text)
    for key in ("reason", "parsed_rules", "assumptions"):
        if parser_output.get(key) != expected[key]:
            raise ValueError(f"Parser {key} 与原文或拒绝策略不符")
    gaps = parser_output.get("missing_fields")
    if not isinstance(gaps, list) or sorted(gaps) != sorted(expected["missing_fields"]):
        raise ValueError("Parser missing_fields 与原文不符")
