from collections.abc import Mapping
from typing import Any, Optional
import jsonata
import hashlib
import re
from threading import Lock

from models.alert import Alert

class AlertLabelExtractionRule:
    """
    Can replace (or add to) the values of builtin labels, by extracting the values from the LAPI HTTP response directly.
    All defined rules are executed in order and based on the same raw LAPI HTTP response.
    """

    _label: str
    """The label to be replaced or added"""

    _jsonata_expression: jsonata.Jsonata
    """
    The JSONata expression used to extract the value from the LAPI HTTP response.
    Any return type is converted to `string` using the default python type-conversion rules.
    A returned `None` will be discarded.
    """

    _mutex: Lock
    """JSONata expression evaluation mutates its environment while running: that is not thread-safe, so we lock around it."""

    def __init__(self, label: str, jsonata_expression: jsonata.Jsonata):
        if len(label) == 0:
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: Label empty")

        if not re.fullmatch(r"^[a-zA-Z][a-zA-Z0-9_]*$", label):
            # Theoretically, labels may start with _ according to prometheus naming rules.
            # Yet this here is a use-case unsuited for "internal" labels, so we disallow them.
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: Invalid label '{label}'")

        self._label = label
        self._jsonata_expression = jsonata_expression
        self._mutex = Lock()

    @staticmethod
    def parse(raw: dict[str, Any]) -> "AlertLabelExtractionRule":
        if not isinstance(raw, dict):
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: Input must be a dictionary")
        if not isinstance(raw["label"], str):
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: Label must be a string")

        jsonata_expression_str = raw["jsonata_expression"]
        if not isinstance(jsonata_expression_str, str):
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: JSONata expression must be a string")
        if len(jsonata_expression_str) == 0:
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: JSONata expression empty")
        jsonata_expression = jsonata.Jsonata(jsonata_expression_str)
        AlertLabelExtractionRule._augment(jsonata_expression)

        return AlertLabelExtractionRule(
            label=raw["label"],
            jsonata_expression=jsonata_expression
        )

    @staticmethod
    def _augment(expr: jsonata.Jsonata):
        """Assigns all auxiliary (ie. non-stdlib) functions that we additionally provide to the JSONata environment."""
        sha256 = jsonata.Jsonata.JFunction(jsonata.Jsonata.JLambda(AlertLabelExtractionRule._jsonata_sha256), "<s-:s>")
        assert sha256.signature is not None
        sha256.signature.set_function_name("sha256")

        expr.register_function("sha256", sha256)

    @staticmethod
    def _jsonata_sha256(input: str | None = None) -> str | None:
        """hashes the input string using SHA-256 and returns the hexadecimal digest of 64 chars"""
        if input is None:
            return None
        if not isinstance(input, str):
            raise jsonata.JException("T0410", -1, 1)
        return hashlib.sha256(input.encode("utf-8")).hexdigest()

    def label(self) -> str:
        return self._label

    def evaluate(self, raw_alert: dict[str, Any]) -> str | None:
        """
        Evaluates the JSONata expression against the given alert's JSON object from the LAPI response and returns the extracted string value (supporting trivial conversions from bool/int/float as well).
        """
        result = self._eval_impl(raw_alert)

        if result is None:
            return None
        if isinstance(result, bool):
            return str(result).lower() # python makes this "True"/"False", which is not interoperable with anything except python
        if isinstance(result, (int, float)):
            return str(result)
        if not isinstance(result, str):
            raise ValueError(f"{AlertLabelExtractionRule.__name__}: JSONata expression returned unsupported type {type(result)}")
        return result

    def _eval_impl(self, raw_alert: dict[str, Any]) -> Any | None:
        """workaround on how the jsonata library uses a threadlocal variable to extract $now/$millis instead of the correct instance being invoked"""
        result: Any | None = None
        with self._mutex:
            prev: jsonata.Jsonata | None
            try:
                prev = jsonata.Jsonata.CURRENT.jsonata
            except: # AttributeError if CURRENT.jsonata is not set
                prev = None

            try:
                jsonata.Jsonata.CURRENT.jsonata = self._jsonata_expression # JSONata updates the .timestamp during evaluation itself. No need to manually compute it here.

                # bindings={} creates a temporary evaluation frame to prevent the expression storing its environment mutations in a persistant frame that would then influence the next invocation
                result = self._eval_unsafe(raw_alert, bindings={})
            finally:
                if prev is not None:
                    jsonata.Jsonata.CURRENT.jsonata = prev
                else:
                    del jsonata.Jsonata.CURRENT.jsonata

        return result

    def _eval_unsafe(self, raw_alert: dict[str, Any], bindings: Optional[jsonata.Jsonata.Frame | Mapping[str, Any]] = None) -> Any | None:
        return self._jsonata_expression.evaluate(raw_alert, bindings) # this possibly throws. acceptable: we better crash the exporter if it's config is broken


class AlertLabelExtractionRuleset:
    """
    The parsed program configuration.
    A single label can be defined multiple times with different extraction rules: last-nonnull-write-wins.
    """

    def __init__(self, rules: list[AlertLabelExtractionRule]):
        self.rules = list(rules) # copy to prevent external modifications

        for r in self.rules:
            if r.label() in Alert.metric_labels() and not r.label() in Alert.overridable_builtin_labels():
                raise ValueError(f"{AlertLabelExtractionRuleset.__name__}: cannot override protected-builtin label '{r.label()}' by a rule")

    def __str__(self):
        label_keys = map(lambda r: r.label(), self.rules)
        return f"AlertLabelExtractionRuleset(rule_labels={list(label_keys)})"

    def is_empty(self) -> bool:
        return len(self.rules) == 0

    def get_additional_labels(self) -> list[str]:
        """
        Returns a list of label keys that are not already represented in the generated metric "alert details" labelset, due to not being built-in
        """
        labels_per_rule = [r.label() for r in self.rules if r.label() not in Alert.metric_labels()]
        deduped_labels: list[str] = []

        # we dont do just `list(set(labels_per_rule))` because we want to be explicit about retaining insertion order
        for label in labels_per_rule:
            if label not in deduped_labels:
                deduped_labels.append(label)
        return deduped_labels

    @staticmethod
    def parse(raw: list[dict[str, Any]] | dict[str, list[dict[str, Any]]]) -> "AlertLabelExtractionRuleset":
        if isinstance(raw, dict) and isinstance(raw.get("rules"), list):
            raw = raw["rules"]

        if not isinstance(raw, list):
            raise ValueError(str(AlertLabelExtractionRuleset.__name__) + ": Input must be a list (or { rules:list<rule> })")

        rules = [AlertLabelExtractionRule.parse(i) for i in raw]
        return AlertLabelExtractionRuleset(rules)

    @staticmethod
    def parse_optional(raw: list[dict[str, Any]] | dict[str, list[dict[str, Any]]] | None) -> "AlertLabelExtractionRuleset":
        if raw is None:
            return AlertLabelExtractionRuleset([])
        return AlertLabelExtractionRuleset.parse(raw)
