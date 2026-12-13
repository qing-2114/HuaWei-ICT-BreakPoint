import re
from unicodedata import normalize

from agentarts.agents.parser.guard import is_injection
from agentarts.knowledge.search import canonical, content, load_cards
from agentarts.scripts.safety_scan import sensitive

TOPICS = (
    ("return", r"退[回货款]|凑单|扣回|逆向售后", "A03 B03 C03"),
    (
        "priority",
        r"会员(?:折扣|[0-9.]+折)|满减|满\d+元?减|计价顺序|折后价|先打折",
        "A01 B01 B02 C02",
    ),
    (
        "exclusive",
        r"互斥|叠加|同享|(?:买赠|优惠|抵扣|直播|运费|东|代金)[券码]|二选一",
        "A02 B02 C01",
    ),
    ("gift", r"赠品|赠送|满赠|买赠", "A04"),
    ("budget", r"预算|熔断|资金池", "A05 B04 C05"),
    ("quota", r"限[领购用次]|每人|每位用户|同一账号", "A06 B04 C04"),
    ("boundary", r"边界|舍入|进位|取整|实付|毛利|临界|门槛", "A07"),
    ("rounding", r"舍入|进位|取整", "C02"),
    ("external", r"外部参考|法规|法务|平台规则", "B05"),
)
SOURCES = (
    (
        "order",
        "https://help.youzan.com/displaylist/detail_4_4-1-302201",
        "会员折后价影响满减门槛，核对用哪一步的金额判定。",
        ("priority", "boundary"),
    ),
    (
        "gifts",
        "https://help.youzan.com/displaylist/detail_5_5-1-309649",
        "赠品与券同享时分别检查活动和券两侧的配置。",
        ("gift", "exclusive"),
    ),
    (
        "mutual",
        "https://help.youzan.com/displaylist/detail_5_5-1-309648",
        "买赠券和满额送赠品应分别测试，不沿用同一套叠加许可。",
        ("gift", "exclusive"),
    ),
    (
        "refund",
        "https://help.jd.com/user/issue/169-1077.html",
        "退货后返券取决于券种及相关商品是否全部退回，需核对售后范围。",
        ("return",),
    ),
)


def standardize(raw):
    if not isinstance(raw, str) or not 0 < len(raw) <= 8192:
        raise ValueError("invalid text")
    if is_injection(raw) or sensitive(raw):
        raise ValueError("blocked text")
    text = normalize("NFKC", raw)
    text = re.sub(r"(?<=\d) +(?=元|折|减|件|张)|(?<=满) +(?=\d)|(?<=减) +(?=\d)", "", text)
    text = re.sub(r"(?<=会员)享(?=\d)", "", text)
    text = re.sub(r"(?<=\d)\.00(?=元)", "", text)
    text = re.sub(r"(?<=满)(\d+)元立减", r"\1元减", text)
    text = re.sub(r"(?<=\d元)[,、](?=会员|优惠券|直播券)", "；", text)
    text = re.sub(r"(?<=折)[,、](?=可叠加|优惠券|直播券|支持)", "；", text)
    text = re.sub(r"(?<=券)[,、](?=支持|允许)", "；", text)
    return text.replace(";", "；").replace(",", "，")


def route(text, library, hits=None):
    query = canonical(text)
    cards = {c["id"]: c for c in load_cards(library)}
    index = {key: content(card) for key, card in cards.items()}
    ranks = {}
    tags = set()
    for topic, pattern, keys in TOPICS:
        if match := re.search(pattern, query):
            tags.add(topic)
            for key in keys.split():
                if key in index:
                    ranks[key] = min(ranks.get(key, len(query)), match.start())
    accepted = []
    if hits is None:
        hits = [{"id": key, "content": value} for key, value in index.items()]
    if not isinstance(hits, list) or len(hits) > 20:
        raise ValueError("invalid hits")
    for hit in hits:
        if not isinstance(hit, dict):
            continue
        cid = hit.get("id")
        if (
            isinstance(cid, str)
            and cid in ranks
            and hit.get("content") == index[cid]
            and all(
                hit.get(field, cards[cid][field]) == cards[cid][field]
                for field in ("kb_type", "version", "scope", "source", "review_status")
            )
            and cid not in accepted
        ):
            accepted.append(cid)
    accepted.sort(key=lambda key: (ranks[key], key))
    accepted = accepted[:5]
    anchors = {"order": "B01", "gifts": "B02", "mutual": "B02", "refund": "B03"}
    refs = [
        {"ref": key, "url": url, "check": check, "card": anchors[key]}
        for key, url, check, required in SOURCES
        if library == "B" and set(required) <= tags and anchors[key] in accepted
    ]
    return [{"id": k, "content": index[k]} for k in accepted], refs
