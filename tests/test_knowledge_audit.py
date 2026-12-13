import pytest

from tools import knowledge_audit as ka


@pytest.fixture
def nodes():
    configs = {n["id"]: {} for n in ka.CHAIN}
    for key, (kb, name) in ka.LIBRARIES.items():
        configs[key]["repos"] = [{"id": kb, "name": name}]
    for key in (*ka.ROLES, "node_retest"):
        configs[key]["model"] = {
            "model_name": "glm.5.2-arkts-spark",
            "model_type": "LLM",
            "model_deployment_id": "demo",
        }
    return configs


def test_bound_resources(nodes):
    assert ka.bindings(nodes) == {"libraries": 3, "roles": 5, "model_deployments": 1}


@pytest.mark.parametrize(
    ("key", "field", "value"),
    [
        ("node_ideas", "id", "B"),
        ("node_templates", "name", "BreakPoint-B-规则术语"),
        ("node_terms", "id", ""),
        ("node_red", "model_deployment_id", ""),
        ("node_parser", "model_deployment_id", "other"),
        ("node_judge", "model_name", "unknown"),
        ("node_retest", "model_type", "other"),
    ],
)
def test_resource_drift(nodes, key, field, value):
    config = nodes[key]
    target = config["repos"][0] if key in ka.LIBRARIES else config["model"]
    target[field] = value
    with pytest.raises(ValueError):
        ka.bindings(nodes)


def test_private_file_is_never_executed(tmp_path):
    export = tmp_path / "test.jsonl"
    export.write_bytes(b"invalid")
    with pytest.raises(ValueError, match="digest"):
        ka.check_export(export)


@pytest.fixture(scope="module")
def controls():
    ka.SnapshotTests.setUpClass()
    return ka.controls(ka.SnapshotTests(), ka.catalog())


@pytest.mark.parametrize("case", ["empty", "unrelated", "cross_library"])
def test_fallback_is_distinguishable_from_admitted_hits(controls, case):
    row = controls[case]["baseline"]
    for role, (kb, _) in ka.ROLES.items():
        stats = row["knowledge"][kb]
        assert stats["hits"] == int(case != "empty")
        assert stats["accepted"] == []
        assert sorted(stats["embedded_fallback"]) == row["delivered"][role]
        assert all(cid.startswith(kb) for cid in row["delivered"][role])


def test_filtered_route_rejects_irrelevant_cards_and_preserves_refund(controls):
    for role, (kb, _) in ka.ROLES.items():
        irrelevant = controls["off_topic"]
        assert irrelevant["baseline"]["delivered"][role] == [kb + "05"]
        assert irrelevant["filtered"]["delivered"][role] == []
        assert controls["duplicate"]["filtered"]["delivered"][role] == [kb + "03"]
        assert controls["refund"]["filtered"]["delivered"][role] == [kb + "03"]


@pytest.mark.parametrize("key", ka.TOPICS)
def test_labeled_targets_do_not_depend_on_case_id(key):
    text = ka.CASES[key]["query"]["request"]["raw_rule_text"]
    assert set(ka.TOPICS[key]) <= ka.relevant_ids(text)


def test_unknown_and_normalized_variants():
    assert ka.relevant_ids("晴天") == {"B01"}
    assert {"A03", "B03", "C03"} <= ka.relevant_ids("多次 退 货")
    assert {"A01", "C02"} <= ka.relevant_ids("满 ２００ 减２０")
    assert "B05" in ka.relevant_ids("请业务和法务复核")


def test_five_roles_must_bind_same_custom_model(nodes):
    for key in (*ka.ROLES, "node_retest"):
        nodes[key].update(enable_thinking=True)
        nodes[key]["model"].update(model_name="deepseek-flash", model_id="model", auth_id="private")
    assert ka.check_flash(nodes)["roles"] == 5
    nodes["node_parser"]["enable_thinking"] = False
    with pytest.raises(ValueError, match="node_parser"):
        ka.check_flash(nodes)
    nodes["node_parser"]["enable_thinking"] = True
    nodes["node_retest"]["model"]["auth_id"] = "other"
    with pytest.raises(ValueError, match="model identity"):
        ka.check_flash(nodes)
