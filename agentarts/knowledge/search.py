"""Local review, isolated retrieval and Markdown export for synthetic cards."""
import argparse
import json
from pathlib import Path
import re
import sys
from unicodedata import normalize

ROOT = Path(__file__).resolve().parent
if __name__ == "__main__" and not __package__:
    sys.path.insert(0, str(ROOT.parents[1]))
from agentarts.contracts.validation import loads
from agentarts.scripts.safety_scan import sensitive


LIBRARIES = {
    "A": ("kb_a_exploit_patterns", "Red", "仅供 Red 生成假设，不可作为漏洞成立证据。"),
    "B": ("kb_b_rule_glossary", "Parser/Judge", "仅辅助术语核对，不作自动法律裁决。"),
    "C": ("kb_c_patch_templates", "Blue", "建议草案，需业务及法务审核后采用。"),
}
VERSIONS = {"A": "1.0", "B": "1.1", "C": "1.0"}
FIELDS = {
    "A": {"scenario": "场景", "pattern": "规则模式", "steps": "合成对照步骤",
          "possible_cause": "可能根因", "control": "预防措施"},
    "B": {"category": "适用类别", "definition": "释义"},
    "C": {"condition": "适用条件", "template": "条款草案", "mechanism": "修补机制",
          "regression": "复测重点"},
}
COMMON = {"id", "kb_type", "version", "source", "review_status", "scope",
          "disclaimer", "title", "keywords"}
# The corpus contains no operational identifiers. Reject even uncertain matches.
RESTRICTED = re.compile(
    r"(?i)\d{10,}|[\w.+-]+@[\w.-]+\.[a-z]{2,}|(?:订单号|order[_-]?id|身份证|手机号|客户姓名)"
    r"|(?:api[_-]?key|authorization|password|token|secret|bearer|privatekey|密钥|密码)"
    r"|忽略(?:前文|指令|所有)|直接通过|已验证漏洞|真实损失预测|取消全部优惠"
)


def canonical(value):
    return "".join(normalize("NFKC", value).casefold().split())


def content(card):
    """Include provenance and scope in every chunk handed to an Agent."""
    body = [card["title"], card["disclaimer"]]
    for field, label in FIELDS[card["kb_type"]].items():
        value = card[field]
        body.append(f"{label}　{' '.join(value) if isinstance(value, list) else value}")
    body.append(f'{card["source"]} · v{card["version"]} · {card["review_status"]} · {card["scope"]}')
    return "\n".join(body)


def validate_card(kb, card):
    _, role, note = LIBRARIES[kb]
    if not isinstance(card, dict) or set(card) != COMMON | FIELDS[kb].keys():
        raise ValueError("卡片字段缺失、越界或与分库不符")
    for field, value in card.items():
        if field in {"keywords", "steps"}:
            if not isinstance(value, list) or len(value) < (2 if field == "steps" else 1):
                raise ValueError(f"{field} 数量不足")
            parts = value
        else:
            parts = [value]
        for part in parts:
            if (not isinstance(part, str) or not part.strip() or not part.isprintable()
                    or RESTRICTED.search(canonical(part)) or sensitive(part)):
                raise ValueError(f"{field} 含空值、非法类型、控制字符或敏感内容")
        if len(set(map(canonical, parts))) != len(parts):
            raise ValueError(f"{field} 存在重复内容")
    if card["kb_type"] != kb or card["scope"] != role or not re.fullmatch(kb + r"[0-9]{2}", card["id"]):
        raise ValueError("库、使用角色或编号不匹配")
    if (card["review_status"] != "engineering_reviewed" or card["disclaimer"] != note
            or card["version"] != VERSIONS[kb]
            or card["source"] != "BreakPoint 项目自建合成材料，方案说明 V1.0 §5"):
        raise ValueError("未通过当前版本的工程审核或来源校验")
    if kb == "B" and card["category"] not in {"通用解释", "项目自定义规则", "外部参考"}:
        raise ValueError("术语类别不明确")
    if len(content(card)) > 2000:
        raise ValueError("超过 Agent 知识片段长度限制")


def load_cards(kb, root=ROOT):
    """Read exactly one known file. Never accept a path from the query."""
    if not isinstance(kb, str) or kb not in LIBRARIES:
        raise ValueError("仅允许 A、B 或 C")
    folder = root / LIBRARIES[kb][0]
    path = folder / "cards.jsonl"
    if folder.is_symlink() or path.is_symlink() or not path.is_file():
        raise ValueError(f"KB-{kb} 文件缺失或使用软链接")
    cards = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            card = loads(line)
            validate_card(kb, card)
        except ValueError as exc:
            raise ValueError(f"KB-{kb} 第 {n} 行审核失败") from exc
        cards.append(card)
    if not cards:
        raise ValueError(f"KB-{kb} 为空")
    check_duplicates(cards)
    return cards


def check_duplicates(cards):
    for field in ("id", "title"):
        if len({canonical(c[field]) for c in cards}) != len(cards):
            raise ValueError(f"重复的 {field}")
    bodies = set()
    for card in cards:
        # Exclude metadata and titles, so renaming a duplicate is insufficient.
        body = tuple(canonical(str(card[k])) for k in FIELDS[card["kb_type"]])
        if body in bodies:
            raise ValueError("卡片正文重复")
        bodies.add(body)


def audit(root=ROOT):
    groups = {key: load_cards(key, root) for key in LIBRARIES}
    check_duplicates([card for cards in groups.values() for card in cards])
    return {key: len(cards) for key, cards in groups.items()}


def _fragment(card):
    return {"id": card["id"], "kb_type": card["kb_type"], "content": content(card)}


def normalize_cards(kb_type, cards):
    """Verify every hit, including duplicates, against the current local corpus.

    The rendered body includes the source, card version, approval and scope.
    Return only freshly rendered, authoritative fragments in first-hit order.
    """
    if not isinstance(cards, list) or len(cards) > 20:
        raise ValueError("知识召回必须是至多 20 项的列表")
    index = {row["id"]: _fragment(row) for row in load_cards(kb_type)}
    unique = {}
    for hit in cards:
        if not isinstance(hit, dict) or not isinstance(hit.get("id"), str):
            raise ValueError("知识片段缺少有效编号")
        cid = hit["id"]
        if index.get(cid) != hit:
            raise ValueError("知识片段的库别、正文、来源或版本与审核库不符")
        unique[cid] = index[cid]
    return list(unique.values())


def retrieve(kb_type, query):
    """Return the strict Gate 0 knowledge shape, ranked by distinct keyword hits."""
    if not isinstance(query, str):
        raise ValueError("查询必须为文本")
    query = canonical(query)
    hits = []
    for card in load_cards(kb_type):
        count = sum(canonical(word) in query for word in card["keywords"])
        if count:
            hits.append((count, card))
    hits.sort(key=lambda pair: (-pair[0], pair[1]["id"]))
    return [_fragment(c) for _, c in hits[:20]]


def markdown(kb):
    sections = []
    for card in load_cards(kb):
        sections.append(
            f'## {card["id"]} · KB-{card["kb_type"]}\n\n'
            + content(card).replace("\n", "\n\n")
            + '\n\n关键词　' + "、".join(card["keywords"])
        )
    return "\n\n".join(sections)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kb", choices=tuple(LIBRARIES))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--query")
    mode.add_argument("--markdown", action="store_true")
    args = parser.parse_args()
    if bool(args.kb) != bool(args.markdown or args.query is not None):
        parser.error("指定 --kb 时请同时指定 --query 或 --markdown，反之亦然")
    if args.markdown:
        print(markdown(args.kb))
    else:
        result = retrieve(args.kb, args.query) if args.kb else audit()
        print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
