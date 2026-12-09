from prometheus_client.metrics_core import GaugeMetricFamily, CounterMetricFamily, InfoMetricFamily

from models import Decision, Allowlist, AllowlistItem, Alert
from models import AlertMetricName

# --- Grand Totals ---
def alerts_grand_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.ALERTS_GRAND_TOTAL.prefixed(),
        "Grand total of alerts by country, network and scenario",
        labels=Alert.grand_total_metric_labels()
    )
def decisions_grand_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.DECISIONS_GRAND_TOTAL.prefixed(),
        "Grand total of decisions by country, network and scenario",
        labels=Alert.decisions_grand_total_metric_labels()
    )
def events_count_grand_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.EVENTS_COUNT_GRAND_TOTAL.prefixed(),
        "Grand total of events by country, network and scenario",
        labels=Alert.grand_total_metric_labels()
    )

# --- Decisions ---
def decisions() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.DECISIONS.prefixed(),
        "Number of currently active CrowdSec decisions",
        labels=Decision.metric_labels(),
    )

def decisions_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.DECISIONS_TOTAL.prefixed(),
        "Total decisions by offender",
        labels=Alert.total_metric_labels()
    )
# --- Alerts ---
def alerts(additional_labels: list[str]) -> GaugeMetricFamily :
    return GaugeMetricFamily(
        AlertMetricName.ALERTS.prefixed(),
        "Details of currently active CrowdSec alerts",
        labels=Alert.metric_labels() + additional_labels,
    )

def alerts_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.ALERTS_TOTAL.prefixed(),
        "Total alerts fetched from /v1/alerts since exporter start",
        labels=Alert.total_metric_labels()
    )

def alert_created() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALERT_CREATED.prefixed(),
        "Timestamp of the creation of each CrowdSec alert",
        labels=Alert.created_metric_labels(),
    )

def alert_start() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALERT_START.prefixed(),
        "Timestamp of the start of each CrowdSec alert",
        labels=Alert.start_metric_labels(),
    )

def alert_stop() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALERT_STOP.prefixed(),
        "Timestamp of the stop of each CrowdSec alert",
        labels=Alert.stop_metric_labels(),
    )
def alert_events_count() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALERT_EVENTS_COUNT.prefixed(),
        "Number of events for each CrowdSec alert",
        labels=Alert.events_count_metric_labels(),
    )
def alert_decisions_count() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALERT_DECISIONS_COUNT.prefixed(),
        "Number of decisions for each CrowdSec alert",
        labels=Alert.decisions_count_metric_labels(),
    )
# --- Events ---
def events_total() -> CounterMetricFamily:
    return CounterMetricFamily(
        AlertMetricName.EVENTS_TOTAL.prefixed(),
        "Total number of events for each CrowdSec alert",
        labels=Alert.total_metric_labels(),
    )
# --- Allowlists ---
def allowlists() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLISTS.prefixed(),
        "Details about each CrowdSec allowlist",
        labels=Allowlist.metric_labels(),
    )

def allowlist_created() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_CREATED.prefixed(),
        "Timestamp of the creation of each CrowdSec allowlist",
        labels=Allowlist.created_metric_labels(),
    )

def allowlist_updated() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_UPDATED.prefixed(),
        "Timestamp of the last update of each CrowdSec allowlist",
        labels=Allowlist.updated_metric_labels(),
    )

def allowlist_console_managed() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_CONSOLE_MANAGED.prefixed(),
        "Indicates whether each CrowdSec allowlist is console managed",
        labels=Allowlist.console_managed_metric_labels(),
    )

def allowlists_total(current_total: int) -> CounterMetricFamily:
    c = CounterMetricFamily(
        AlertMetricName.ALLOWLISTS_TOTAL.prefixed(),
        "Total number of CrowdSec allowlists fetched from /v1/allowlists since exporter start",
        labels=[],
    )
    c.add_metric([], current_total)
    return c

def allowlist_items() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_ITEMS.prefixed(),
        "Detail information for each allowlist item",
        labels=AllowlistItem.metric_labels(),
    )
def allowlist_items_total(current_total: int) -> CounterMetricFamily:
    c = CounterMetricFamily(
        AlertMetricName.ALLOWLIST_ITEMS_TOTAL.prefixed(),
        "Total number of CrowdSec allowlist items fetched from /v1/allowlists since exporter start",
        labels=[],
    )
    c.add_metric([], current_total)
    return c
def allowlist_item_created() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_ITEM_CREATED.prefixed(),
        "Timestamp of the creation of each CrowdSec allowlist item",
        labels=AllowlistItem.created_metric_labels(),
    )
def allowlist_item_expiration() -> GaugeMetricFamily:
    return GaugeMetricFamily(
        AlertMetricName.ALLOWLIST_ITEM_EXPIRATION.prefixed(),
        "Timestamp of the expiration of each CrowdSec allowlist item (can be in the future or past)",
        labels=AllowlistItem.expiration_metric_labels(),
    )

# --- Exporter infos ---
def exporter_info(version: str) -> InfoMetricFamily:
    m = InfoMetricFamily(
        "crowdsec_exporter",
        "Static build and version metadata for this exporter instance",
    )
    m.add_metric(value={"version": version}, labels=[])
    return m

def crowdsec_up(is_up: bool) -> GaugeMetricFamily:
    m = GaugeMetricFamily(
        "crowdsec_up",
        "Whether the CrowdSec instance is up",
    )
    is_up_value = 1 if is_up else 0
    m.add_metric([], is_up_value)
    return m

def polls_total(current_total: int) -> CounterMetricFamily:
    c = CounterMetricFamily(
        "crowdsec_polls_total",
        "Total attempted LAPI polls (successes + failures) since exporter start",
    )
    c.add_metric([], current_total)
    return c

def poll_errors_total(current_total: int) -> CounterMetricFamily:
    c = CounterMetricFamily(
        "crowdsec_poll_errors_total",
        "Total failed LAPI poll attempts",
    )
    c.add_metric([], current_total)
    return c

def last_poll_duration_seconds(value: float) -> GaugeMetricFamily:
    g = GaugeMetricFamily(
        "crowdsec_last_poll_duration_seconds",
        "Duration of the last LAPI poll in seconds (covering all endpoints)",
    )
    g.add_metric([], value)
    return g

def last_heartbeat_duration_seconds(value: float) -> GaugeMetricFamily:
    g = GaugeMetricFamily(
        "crowdsec_last_heartbeat_duration_seconds",
        "Duration of the last LAPI heartbeat in seconds",
    )
    g.add_metric([], value)
    return g
