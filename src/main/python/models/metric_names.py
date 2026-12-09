import enum

class AlertMetricName(str, enum.Enum):
    """Those metrics that we compute from the alert data"""

    ALERTS_GRAND_TOTAL = "alerts_grand_total"
    DECISIONS_GRAND_TOTAL = "decisions_grand_total"
    EVENTS_COUNT_GRAND_TOTAL = "events_grand_total"
    DECISIONS = "decisions"
    DECISIONS_TOTAL = "decisions_total"
    ALERTS = "alerts"
    ALERTS_TOTAL = "alerts_total"
    ALERT_CREATED = "alert_created"
    ALERT_START = "alert_start"
    ALERT_STOP = "alert_stop"
    ALERT_EVENTS_COUNT = "alert_events_count"
    ALERT_DECISIONS_COUNT = "alert_decisions_count"
    EVENTS_TOTAL = "events_total"
    ALLOWLISTS = "allowlists"
    ALLOWLIST_CREATED = "allowlist_created"
    ALLOWLIST_UPDATED = "allowlist_updated"
    ALLOWLIST_CONSOLE_MANAGED = "allowlist_console_managed"
    ALLOWLISTS_TOTAL = "allowlists_total"
    ALLOWLIST_ITEMS = "allowlist_items"
    ALLOWLIST_ITEMS_TOTAL = "allowlist_items_total"
    ALLOWLIST_ITEM_CREATED = "allowlist_item_created"
    ALLOWLIST_ITEM_EXPIRATION = "allowlist_item_expiration"

    def prefixed(self) -> str:
        return f"crowdsec_{self.value}"

    @staticmethod
    def parse_all(metric_names: list[str]) -> list[AlertMetricName]:
        """Parse a list of metric names into AlertMetricName enum members."""
        if len(metric_names) == 1 and metric_names[0] == "all":
            return [i for i in AlertMetricName]

        parsed_metric_names: list[AlertMetricName] = []
        for metric_name in metric_names:
            try:
                parsed_metric_names.append(AlertMetricName(metric_name))
            except ValueError:
                raise ValueError(f"Invalid metric name: {metric_name}")
        return parsed_metric_names
