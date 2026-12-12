"""Enums from docs/06-contracts.md section 6.2."""

from enum import Enum


class EventType(str, Enum):
    process_start = "process_start"
    process_end = "process_end"
    network_connect = "network_connect"
    dns_query = "dns_query"
    file_create = "file_create"
    file_delete = "file_delete"
    file_access = "file_access"
    registry_set = "registry_set"


class EventSource(str, Enum):
    sysmon = "sysmon"
    security = "security"
    agent = "agent"


class Severity(str, Enum):
    info = "info"
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"

    @property
    def rank(self) -> int:
        """Numeric order 0 (info) .. 4 (critical)."""
        return _SEVERITY_ORDER.index(self)

    @classmethod
    def max(cls, *values: "Severity | None") -> "Severity | None":
        present = [v for v in values if v is not None]
        return max(present, key=lambda s: s.rank) if present else None


_SEVERITY_ORDER = [
    Severity.info,
    Severity.low,
    Severity.medium,
    Severity.high,
    Severity.critical,
]


class IncidentStatus(str, Enum):
    new = "new"
    investigating = "investigating"
    awaiting_approval = "awaiting_approval"
    contained = "contained"
    resolved = "resolved"
    false_positive = "false_positive"


OPEN_INCIDENT_STATUSES = frozenset(
    {
        IncidentStatus.new,
        IncidentStatus.investigating,
        IncidentStatus.awaiting_approval,
        IncidentStatus.contained,
    }
)


class Verdict(str, Enum):
    malicious = "malicious"
    suspicious = "suspicious"
    benign = "benign"
    inconclusive = "inconclusive"


class ActionType(str, Enum):
    kill_process = "kill_process"
    block_connection = "block_connection"
    quarantine_file = "quarantine_file"
    remove_persistence = "remove_persistence"


class ActionStatus(str, Enum):
    proposed = "proposed"
    approved = "approved"
    rejected = "rejected"
    sent = "sent"
    succeeded = "succeeded"
    failed = "failed"
    undo_requested = "undo_requested"
    undone = "undone"
    undo_failed = "undo_failed"


class CommandKind(str, Enum):
    execute = "execute"
    undo = "undo"


class CommandStatus(str, Enum):
    pending = "pending"
    delivered = "delivered"
    succeeded = "succeeded"
    failed = "failed"
    expired = "expired"


class StepKind(str, Enum):
    plan = "plan"
    tool_call = "tool_call"
    tool_result = "tool_result"
    hypothesis = "hypothesis"
    validation = "validation"
    verification = "verification"
    report = "report"
    info = "info"
    error = "error"


class FindingType(str, Enum):
    confirmed = "confirmed"
    hypothesis = "hypothesis"


class ReportMode(str, Enum):
    ai = "ai"
    rules_only = "rules_only"


class HostStatus(str, Enum):
    online = "online"
    offline = "offline"


class NodeType(str, Enum):
    host = "host"
    process = "process"
    file = "file"
    ip = "ip"
    domain = "domain"
    registry = "registry"
    user = "user"


class EdgeType(str, Enum):
    spawned = "spawned"
    accessed = "accessed"
    created = "created"
    deleted = "deleted"
    connected = "connected"
    resolved = "resolved"
    modified = "modified"
