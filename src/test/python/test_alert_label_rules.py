"""Tests for JSONata alert label extraction and its metric integration."""

import gc
import hashlib
import weakref
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta

import jsonata
import pytest

import metrics
from alert_label_rules import AlertLabelExtractionRule, AlertLabelExtractionRuleset
from alert_parser import AlertParser
from collector import CrowdsecCollector
from counter import TotalCounterCollection
from scenario import ScenarioRewriter


def _rule(label: str, expression: str) -> dict[str, str]:
    return {"label": label, "jsonata_expression": expression}


def _parser(*rules: dict[str, str], rewriter: ScenarioRewriter | None = None) -> AlertParser:
    return AlertParser(AlertLabelExtractionRuleset.parse(list(rules)), rewriter)


@pytest.mark.parametrize("label", ["id", "uuid", "country", "ip", "simulated", "decision_scope"])
def test_non_overridable_builtin_labels_are_rejected(label):
    with pytest.raises(ValueError, match="cannot override protected-builtin label"):
        AlertLabelExtractionRuleset.parse([_rule(label, '"value"')])


@pytest.mark.parametrize(
    "raw",
    [
        {"label": None, "jsonata_expression": "scenario"},
        {"label": "extra", "jsonata_expression": None},
        _rule("bad-label", "scenario"),
        _rule("bad\n", "scenario"),
        _rule("extra", ""),
    ],
)
def test_invalid_rules_are_rejected(raw):
    with pytest.raises(ValueError):
        AlertLabelExtractionRule.parse(raw)


@pytest.mark.parametrize(
    "expression, expected",
    [
        ("true", "true"),
        ("false", "false"),
        ("0", "0"),
        ("1.5", "1.5"),
        ('""', ""),
        ("missing", None),
    ],
)
def test_scalar_results_are_converted(expression, expected):
    rule = AlertLabelExtractionRule.parse(_rule("extra", expression))
    assert rule.evaluate({}) == expected


def test_non_scalar_result_is_rejected():
    rule = AlertLabelExtractionRule.parse(_rule("extra", "[1, 2]"))
    with pytest.raises(ValueError, match="unsupported type"):
        rule.evaluate({})


def test_rules_apply_in_order_and_preserve_unmatched_values(raw_alert):
    parser = _parser(
        _rule("scenario", '"first"'),
        _rule("scenario", "missing"),
        _rule("scenario", '"last"'),
        _rule("target", '"first-target"'),
        _rule("target", "missing"),
        _rule("missing_extra", "missing"),
    )
    alert = parser.parse(raw_alert())

    assert alert.scenario == "last"
    assert alert.additional_labels == {"target": "first-target", "missing_extra": ""}

    fallback = _parser(_rule("scenario", "missing")).parse(raw_alert())
    assert fallback.scenario == "crowdsecurity/ssh-bf"


def test_empty_string_is_a_valid_builtin_override(raw_alert):
    alert = _parser(_rule("scenario", '""')).parse(raw_alert())
    assert alert.scenario == ""


def test_expression_extracts_event_metadata(raw_alert):
    raw = raw_alert()
    raw["events"] = [
        {"timestamp": 1, "meta": [{"key": "message", "value": "first"}]},
        {"timestamp": 2, "meta": [{"key": "message", "value": "second"}]},
    ]
    alert = _parser(_rule("event_message", '$sort(events.meta[key="message"].value)[-1]')).parse(raw)
    assert alert.additional_labels["event_message"] == "second"


def test_scenario_rewrite_and_unmatched_labels_reach_metric_output(raw_alert):
    rewriter = ScenarioRewriter.parse(";^extracted;normalized;")
    parser = _parser(
        _rule("scenario", '"extracted scenario"'),
        _rule("target", "missing"),
        rewriter=rewriter,
    )
    alert = parser.parse(raw_alert(decisions_count=1))
    collector = CrowdsecCollector.__new__(CrowdsecCollector)
    collector._parser = parser

    instance = collector._collect_alerts([alert])
    assert instance.samples[0].labels["scenario"] == "normalized scenario"
    assert instance.samples[0].labels["target"] == ""

    counters = [TotalCounterCollection(100, timedelta(minutes=5)) for _ in range(3)]
    collector._update_totals([alert], *counters)
    total = counters[0].collect(metrics.alerts_total())
    for metric in (
        total,
        counters[0].collect_grand_totals(metrics.alerts_grand_total()),
        counters[1].collect_grand_totals(metrics.events_count_grand_total()),
        counters[2].collect_grand_totals(metrics.decisions_grand_total()),
    ):
        assert metric.samples[0].labels["scenario"] == "normalized scenario"


def test_rule_does_not_retain_raw_alert_between_evaluations():
    class RawAlert(dict):
        pass

    rule = AlertLabelExtractionRule.parse(_rule("extra", "value"))
    raw = RawAlert(value="first")
    reference = weakref.ref(raw)
    assert rule.evaluate(raw) == "first"

    del raw
    gc.collect()
    assert reference() is None
    assert rule.evaluate({"value": "second"}) == "second"


def test_shared_rule_evaluates_concurrently():
    rule = AlertLabelExtractionRule.parse(_rule("extra", '$string(value) & ":" & $substring($now(), 0, 10)'))

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(executor.map(lambda value: rule.evaluate({"value": value}), range(100)))

    for value, result in enumerate(results):
        assert result is not None
        prefix, date = result.split(":")
        assert prefix == str(value)
        assert len(date) == 10


@pytest.mark.parametrize(
    "expression, payload, expected",
    [
        ('$sha256("crowdsecurity/ssh-bf")', {}, hashlib.sha256(b"crowdsecurity/ssh-bf").hexdigest()),
        ('$sha256("")', {}, hashlib.sha256(b"").hexdigest()),
        ('$sha256("äöü")', {}, hashlib.sha256("äöü".encode("utf-8")).hexdigest()),
        ("scenario.$sha256()", {"scenario": "crowdsecurity/ssh-bf"}, hashlib.sha256(b"crowdsecurity/ssh-bf").hexdigest()),
        ("scenario ~> $sha256()", {"scenario": "crowdsecurity/ssh-bf"}, hashlib.sha256(b"crowdsecurity/ssh-bf").hexdigest()),
        ('$join($map(["a", "b"], $sha256), ",")', {}, f"{hashlib.sha256(b'a').hexdigest()},{hashlib.sha256(b'b').hexdigest()}"),
        ("$sha256(missing)", {}, None),
    ],
)
def test_sha256_function_evaluates(expression, payload, expected):
    rule = AlertLabelExtractionRule.parse(_rule("extra", expression))
    assert rule.evaluate(payload) == expected


@pytest.mark.parametrize(
    "expression",
    [
        "$sha256(null)",
        "$sha256(123)",
        "$sha256(true)",
        "$sha256([1, 2])",
        "$sha256({})",
        '$sha256("abc", 10)',
        "$sha256()",
        "$map([null], $sha256)",
        "$map([123], $sha256)",
    ],
)
def test_sha256_rejects_invalid_arguments(expression):
    rule = AlertLabelExtractionRule.parse(_rule("extra", expression))
    with pytest.raises(jsonata.JException):
        rule.evaluate({"scenario": "crowdsecurity/ssh-bf"})


def test_sha256_binding_is_isolated_across_evaluations():
    rule = AlertLabelExtractionRule.parse(
        _rule("extra", 'override ? ($sha256 := "shadowed"; $sha256) : $sha256("abc")')
    )
    assert rule.evaluate({"override": True}) == "shadowed"
    assert rule.evaluate({"override": False}) == hashlib.sha256(b"abc").hexdigest()
