"""Offline, read-only heuristic checks. Never print matched content.

扫描常见凭证、号码和越界实测声明。编码、拆分、同义改写可能漏报，合成
号码也可能触发。交接前仍需人工比对原始记录、截图和脱敏范围，不能用
零命中证明没有泄漏或替代平台原始证据。只允许 UTF-8 文本交付。
"""
import re
import stat
import unicodedata
from pathlib import Path

_FORBIDDEN = re.compile(
    r"(?i)^(?:\.env(?:\..*)?|\.netrc|\.npmrc|\.pypirc|id_(?:rsa|dsa|ed25519).*|"
    r"(?:credentials?|secrets?|private[_-]?key|tokens?)(?:\..*)?|"
    r".*\.(?:pem|key|p12|pfx|jks|log|sqlite3?|db|har|bak|dump|zip|tar|gz)|"
    r"(?:run|debug|access|error|runtime)[_-]?logs?(?:\..*)?)$"
)
_TEXT = {".md", ".txt", ".json", ".jsonl", ".py", ".mjs", ".yml", ".yaml", ".toml", ".csv"}
_ASSIGN = r"""["']?\s*[:=]\s*["']?"""
_CLOUD_KEY = r"(?:huawei[ _-]?cloud[ _-]?(?:sdk[ _-]?)?|sdk[ _-])(?:ak|sk|security[ _-]?token)"
_CHECKS = {
    "疑似凭证": re.compile(
        r"(?i)(?:" + _CLOUD_KEY + r"|api[ _-]?key|access[ _-]?key(?:[ _-]?id)?|secret(?:[ _-]?key)?|"
        r"client[ _-]?secret|(?:access[ _-]?|refresh[ _-]?|id[ _-]?)?token|authorization|"
        r"password|passwd|pwd|username|账号|帐号|用户名|口令|密码|密钥|令牌|\b[as]k\b)"
        + _ASSIGN + r"[\w/+.!@%$~=-]{3,}|"
        r"(?:bearer|basic)\s+[\w+/=.~-]{6,}|-----BEGIN [ A-Z0-9]*PRIVATE KEY-----|"
        r"(?:AKIA|ASIA)[A-Z0-9]{16}|(?:sk-|gh[pousr]_|github_pat_|xox[baprs]-)[\w-]{12,}|"
        r"eyJ[\w-]{6,}\.[\w-]{6,}\.[\w-]{6,}|[\w+-]{1,32}://[^\s/:]+:[^\s/@]+@"
    ),
    "疑似个人联系方式": re.compile(
        r"(?<!\d)1[3-9]\d[ -]?\d{4}[ -]?\d{4}(?!\d)|"
        r"[\w.+-]{1,64}@[\w.-]{1,253}\.[a-zA-Z]{2,}"
    ),
    "疑似订单或个人编号": re.compile(
        r"""(?i)(?:订单(?:编号|号码|号|id)?|order[ _-]?(?:id|no|number)|身份证(?:号)?)"""
        r"""["']?\s*[:=#]?\s*["']?[a-z0-9][a-z0-9_-]{5,}|"""
        r"\b(?:ORD|SO|JD|TB)[_-]?\d{8,}\b|"
        r"(?<![0-9a-f])(?<!\d\.)\d{12,22}(?![0-9a-f])"
    ),
    "未核验的运行标识或发布地址": re.compile(
        r"(?i)(?:trace[ _-]?id|云端运行编号|平台运行编号)" + _ASSIGN + r"[\w-]{5,}|"
        r"(?:发布链接|发布地址|分享链接|publish(?:ed)?[_ -]?url)" + _ASSIGN + r"https?://"
    ),
}

# Avoid treating exact project limits in schema declarations as order IDs.
# Keep the same digits in ordinary text, credentials and order fields visible.
_PROJECT_LIMITS = (10**12 - 10_000, 10**12, -(10**12), 10**15, -(10**15), -(10**19), 2**63 - 1)
_DECLARED_LIMIT = re.compile(
    r'("(?:minimum|maximum)"\s*:\s*|MAX_(?:AMOUNT|CENTS|SEED)\s*=\s*)'
    r'(?:' + "|".join(map(str, _PROJECT_LIMITS)) + r')\b'
)
_PRIVATE_CONTEXT = re.compile(
    r"(?i)" + _CLOUD_KEY + r"|authorization|bearer|(?:api[_-]?key|password|token|密钥|密码)[:=]"
    r"|订单号|order[_-]?id"
)
_INCOMPLETE = re.compile(
    r"(?i)失败|超时|未(?:运行|执行|完成|调用|计算|连接|成功)|异常|断连|"
    r"(?:模型|LLM|AI).{0,12}(?:估算|猜测|推测|预估|代算)|"
    r"(?:估算|猜测|推测|预估|代算).{0,12}(?:模型|LLM|AI)|"
    r"fail(?:ed|ure)?|timed?out|error|incomplete|not(?:run|executed|completed)|"
    r"(?:model|llm).{0,12}(?:estimat|guess|predict)"
)

# Preserve the two documented scopes, even in reports and tables. A matching
# keyword in a different sentence cannot vouch for a newly asserted capability.
_CLAIM = re.compile(
    r"(?i)(?:已(?:经)?(?:在|通过|完成)?(?:华为云)?(?:AgentArts)?(?:控制台|云端|线上|平台)(?:上)?"
    r"(?:完成|成功)?(?:实测|验证|跑通|联调|调通|测试|上线|发布)|"
    r"已(?:经)?(?:在|通过)?(?:华为云(?:AgentArts)?|AgentArts)(?:上)?(?:完成|成功)?"
    r"(?:实测|验证|跑通|联调|调通|测试|上线|发布|部署|运行成功)|"
    r"(?:华为云|AgentArts)(?:上)?(?:已(?:经)?(?:完成)?(?:实测|验证|联调|跑通|测试|发布)|"
    r"(?:实测|验证|联调|运行|调用|测试|发布)(?:已)?(?:通过|完成|成功))|"
    r"(?:控制台|云端|线上|平台)(?:已(?:经)?(?:完成)?(?:实测|验证|联调|跑通|测试|发布)|"
    r"(?:实测|验证|联调|运行|调用|测试|发布|外部调用)(?:已)?(?:通过|完成|成功))|"
    r"(?:网页|工作流|AgentArts)(?:发布成功|已发布|已上线|已部署|已实测)|"
    r"(?:MCP|InvokeRuntime|五角色|全链路|Trace导出)(?:已实测|实测通过|已跑通|已联调)|"
    r"(?:console|cloud)[_ -]?(?:tested|verified|validated|passed|deployed)|"
    r"(?:verified|tested|validated|deployed|passed)(?:[ _-]+(?:in|on|to|via|the|agentarts)){0,4}"
    r"[ _-]+(?:console|cloud)|(?:MCP|AgentArts|InvokeRuntime).{0,18}(?:live call succeeded|deployed successfully))"
)
_RECORDED = re.compile(
    r"(?i)预检|precheck|试运行调用详情|开始→大模型→结束|三库|"
    r"三个(?:独立)?知识库|知识库独立命中|独立知识库|kb[_ -]?[abc]\b"
)
_UNRECORDED = re.compile(
    r"(?i)MCP|InvokeRuntime|网页|发布|HTTP|Trace|API|鉴权|编排|节点|循环|"
    r"五角色|多智能体|全链路|联跑|复测|闭环|导出|部署|工作流内|端到端"
)
_NEGATED = re.compile(
    r"(?i)(?:请勿|切勿|不得|不应|不能|禁止|不可|不要|不许|并未|不曾|未)"
    r"(?:对外|擅自|虚假|直接)?(?:声称|宣称|断言|宣告|说|写成|宣传|表述为|标为|标注为|承诺|表示)"
    r"[^，,；;。!?！？但却]{0,24}$|(?:not(?:yet)?)$"
)
_FALSE_FIELD = re.compile(r"""(?i)^["']?\s*[:=]\s*false\b""")


def _unsupported(line):
    for clause in re.split(r"[。；;!?！？]", _normalize(line)):
        compact = re.sub(r"[\s*`]", "", clause)
        if _RECORDED.search(compact) and not _UNRECORDED.search(compact):
            continue
        # A warning or a false status applies only to its own claim.
        for wording in (compact, clause):
            for claim in _CLAIM.finditer(wording):
                prefix = re.sub(r"[\s*_`-]", "", wording[:claim.start()])
                if _NEGATED.search(prefix) or _FALSE_FIELD.search(wording[claim.end():]):
                    continue
                return True
    return False


def _normalize(text):
    text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m[1], 16)), text)
    return unicodedata.normalize("NFKC", text).translate(
        dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"))
    )


def sensitive(text: str) -> bool:
    """Reject private material before storing untrusted text in a report."""
    if not isinstance(text, str):
        raise ValueError("脱敏检查仅接受文本")
    text = _normalize(text)
    compact = "".join(text.split())
    return bool(_PRIVATE_CONTEXT.search(compact) or
                any(rule.search(text) for rule in _CHECKS.values()))


def unsafe_trace(text: str) -> bool:
    """Successful tool traces must not claim failures or substitute estimates."""
    if sensitive(text):
        return True
    text = _normalize(text)
    compact = re.sub(r"[\s_-]", "", text)
    return bool(_INCOMPLETE.search(compact) or _unsupported(text))


def scan(root: Path) -> list[str]:
    """Inspect a tree without following links. Sort results for reproducible checks."""
    root = Path(root)
    problems = []

    def visit(path):
        relative = path.relative_to(root).as_posix()
        if any(rule.search(_normalize(relative)) for rule in _CHECKS.values()):
            problems.append("<路径已隐藏> 疑似敏感文件名")
            return
        try:
            mode = path.lstat().st_mode
            if stat.S_ISLNK(mode):
                problems.append(f"{relative} 禁止符号链接")
            elif _FORBIDDEN.fullmatch(path.name):
                problems.append(f"{relative} 禁止提交的文件或目录")
            elif stat.S_ISDIR(mode):
                for child in path.iterdir():
                    visit(child)
            elif not stat.S_ISREG(mode) or path == root:
                problems.append(f"{relative} 非普通文件或根目录无效")
            elif path.parent.name == "__pycache__" and path.suffix == ".pyc":
                return  # ignored interpreter cache, still reject links above
            elif path.suffix.lower() not in _TEXT:
                problems.append(f"{relative} 未审核文件类型")
            else:
                text = _normalize(path.read_text(encoding="utf-8"))
                if "\0" in text:
                    problems.append(f"{relative} 二进制内容")
                text = _DECLARED_LIMIT.sub(r"\1#", text)
                for label, rule in _CHECKS.items():
                    found = rule.search(text)
                    if found:
                        number = text.count("\n", 0, found.start()) + 1
                        problems.append(f"{relative}:{number} {label}")
                for number, line in enumerate(text.splitlines(), 1):
                    if _unsupported(line):
                        problems.append(f"{relative}:{number} 超出实测范围的声明")
        except (OSError, UnicodeError):
            problems.append(f"{relative} 不可读或非 UTF-8")

    visit(root)
    return sorted(problems)
