from collections.abc import Callable
from datetime import datetime, timezone

from alert_label_rules import AlertLabelExtractionRuleset
from scenario import ScenarioRewriter
from models._parse_utils import parse_bool_field, parse_datetime_field, parse_int_field, parse_string_field
from models.alert import Alert, AlertEvent, AlertIdentityKey, AlertSource, _parse_meta
from models.decision import Decision

class AlertParser:
    """
    Parses an Alert from it's raw http representation by CrowdSec LAPI.
    Applies scenario rewriting and additional label extraction rules.
    """

    def __init__(
        self,
        ruleset: AlertLabelExtractionRuleset | None = None,
        scenario_rewriter: ScenarioRewriter | None = None
    ):
        self.ruleset = ruleset or AlertLabelExtractionRuleset(rules=[])
        self.scenario_rewriter = scenario_rewriter or ScenarioRewriter(rules=[])

    def parse(self, raw: dict) -> Alert:
        if not isinstance(raw, dict):
            raise ValueError("Alert is not a dict")

        identity_key = AlertIdentityKey.parse(raw) # this must not be overridden by `self.ruleset`, since it is used for deduplication
        # we allow identity_key to be None because the deduplicator handles them too

        created_at = parse_datetime_field(raw, "created_at") or datetime.fromtimestamp(0, tz=timezone.utc)

        events = raw.get("events") or []
        events = tuple(AlertEvent.parse(re) for re in events)

        decisions = raw.get("decisions") or []
        decisions = tuple(
            item for rd in decisions
            if (item := Decision.parse(rd, created_at)) is not None
        )

        scenario = parse_string_field(raw, "scenario")
        scenario = self._parse_label_or(raw, "scenario", scenario)
        scenario = self.scenario_rewriter.apply(scenario)

        additional_labels = {}
        for key in self.ruleset.get_additional_labels():
            additional_labels[key] = self._parse_label(raw, key) or ""

        return Alert(
            id = identity_key.id if identity_key is not None else 0,
            uuid = identity_key.uuid if identity_key is not None else "",

            machine_id = self._parse_label_or(raw, "machine_id", parse_string_field(raw, "machine_id", "")),
            created_at = created_at,
            scenario = scenario,
            scenario_hash = self._parse_label_or(raw, "scenario_hash", parse_string_field(raw, "scenario_hash", "")),
            scenario_version = self._parse_label_or(raw, "scenario_version", parse_string_field(raw, "scenario_version", "")),
            message = parse_string_field(raw, "message", ""),
            events_count = parse_int_field(raw, "events_count"),
            start_at = parse_datetime_field(raw, "start_at") or datetime.fromtimestamp(0, tz=timezone.utc),
            stop_at = parse_datetime_field(raw, "stop_at") or datetime.fromtimestamp(0, tz=timezone.utc),
            capacity = parse_int_field(raw, "capacity"),
            leakspeed = parse_string_field(raw, "leakspeed"),
            simulated = parse_bool_field(raw, "simulated"),
            events = events,
            remediation = parse_bool_field(raw, "remediation"),
            decisions = decisions,
            source = AlertSource.parse(raw.get("source")),
            meta = _parse_meta(raw.get("meta")),
            labels = tuple(str(l) for l in (raw.get("labels") or []) if l),
            kind = parse_string_field(raw, "kind"),
            additional_labels = additional_labels,
        )

    def _parse_label_or(self, raw: dict, label: str, default: str) -> str:
        v = self._parse_label(raw, label)
        if v is None:
            v = default
        return v # do not use `_parse_label(...) or default` because `or` falls-back even for empty strings (since they are python falsy)

    def _parse_label(self, raw: dict, label: str) -> str | None:
        """Applies all rules that match the target label in order, keeping the last-wins-if-not-None value"""
        value = None
        applicable_rules = [r for r in self.ruleset.rules if r.label() == label]
        for rule in applicable_rules:
            n = rule.evaluate(raw)
            if n is not None:
                value = n
        return value

DEFAULT_ALERT_PARSER = AlertParser()
