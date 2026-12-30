from typing import Literal

from pydantic import BaseModel, Field, model_validator


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=1, max_length=200)


class ProjectCreateRequest(BaseModel):
    slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9\-_]*$")
    name: str = Field(min_length=2, max_length=150)
    description: str = Field(default="", max_length=1000)
    allowed_hosts: list[str] = Field(default_factory=list)
    notify_realtime_enabled: bool = True
    notify_periodic_enabled: bool = True
    notify_interval_minutes: int = Field(default=60, ge=1, le=10080)
    default_environment: str = Field(default="Staging", min_length=1, max_length=64)
    default_build_version: str = Field(default="v1.0", min_length=1, max_length=100)
    webhook_url: str | None = Field(default=None, max_length=500)


class ProjectUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=150)
    description: str | None = Field(default=None, max_length=1000)
    allowed_hosts: list[str] | None = None
    notify_realtime_enabled: bool | None = None
    notify_periodic_enabled: bool | None = None
    notify_interval_minutes: int | None = Field(default=None, ge=1, le=10080)
    default_environment: str | None = Field(default=None, min_length=1, max_length=64)
    default_build_version: str | None = Field(default=None, min_length=1, max_length=100)
    webhook_url: str | None = Field(default=None, max_length=500)


class ProjectMembersRequest(BaseModel):
    user_ids: list[int] = Field(default_factory=list)


class ClusterPayload(BaseModel):
    cluster_key: str = Field(min_length=1, max_length=500)
    host: str = Field(min_length=1, max_length=255)
    endpoint_label: str = Field(min_length=1, max_length=500)
    method: str = Field(default="GET", max_length=20)
    path: str = Field(default="/", max_length=500)
    param_name: str = Field(min_length=1, max_length=255)
    param_location: str = Field(default="URL", max_length=32)
    tier: Literal["CONFIRMED", "NOTABLE", "LOW", "NORMAL"] = "NOTABLE"
    count: int = Field(default=1, ge=1)
    sample_input: str = Field(default="", max_length=4000)
    status_code: int = Field(default=0, ge=-2147483648, le=999)
    content_length: int = Field(default=0, ge=0)
    length_diff_percent: float = 0.0
    observation: str = Field(default="", max_length=2000)
    raw_request: str = ""
    raw_response: str = ""
    baseline_response: str = ""

    @model_validator(mode="after")
    def normalize_transport_failure(self):
        if self.status_code <= 0:
            self.tier = "LOW"
        return self


class RunPushRequest(BaseModel):
    project_slug: str = Field(default="", max_length=100)
    environment: str = Field(default="Staging", max_length=64)
    build_version: str = Field(min_length=1, max_length=100)
    source_label: str = Field(default="", max_length=255)
    duration_ms: int = Field(default=0, ge=0)
    total_raw_requests: int = Field(default=0, ge=0)
    hidden_params_found: int = Field(default=0, ge=0)
    hosts: list[str] = Field(default_factory=list)
    scanned_targets: list[str] = Field(default_factory=list)
    clusters: list[ClusterPayload] = Field(default_factory=list)


class TriageUpdateRequest(BaseModel):
    severity: Literal["BLOCKER", "CRITICAL", "HIGH", "MEDIUM", "LOW"] | None = None
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    status: Literal[
        "NEW_TRIAGE",
        "OPEN",
        "ASSIGNED",
        "FIXED_PENDING_RETEST",
        "VERIFIED_FIXED",
        "REOPENED",
        "DEFERRED",
        "FALSE_POSITIVE",
    ] | None = None
    assignee_user_id: int | None = None
    clear_assignee: bool = False
    triage_note: str | None = Field(default=None, max_length=2000)
    steps_to_reproduce: str | None = Field(default=None, max_length=20000)


class DevStatusUpdateRequest(BaseModel):
    status: Literal["FIXED_PENDING_RETEST"] = "FIXED_PENDING_RETEST"
    fix_note: str = Field(default="", max_length=2000)


class RunProgressPayload(BaseModel):
    completed: int = Field(default=0, ge=0)
    total: int = Field(default=0, ge=0)
    active_workers: int = Field(default=0, ge=0)
    state: Literal["RUNNING", "PAUSED"] = "RUNNING"
    status_message: str = Field(default="", max_length=500)


class OperationalAlertPayload(BaseModel):
    alert_type: str = Field(min_length=1, max_length=64)
    severity: Literal["CRITICAL", "HIGH", "WARNING", "INFO"] = "WARNING"
    host: str = Field(default="", max_length=255)
    endpoint: str = Field(default="", max_length=500)
    message: str = Field(min_length=1, max_length=2000)
    status_code: int | None = Field(default=None, ge=0, le=999)
    source: str = Field(default="scanner", max_length=64)


class RunStartRequest(BaseModel):
    project_slug: str = Field(default="", max_length=100)
    environment: str = Field(default="Staging", max_length=64)
    build_version: str = Field(min_length=1, max_length=100)
    source_label: str = Field(default="", max_length=255)
    hosts: list[str] = Field(default_factory=list)
    planned_targets: list[str] = Field(default_factory=list)
    total_planned_requests: int = Field(default=0, ge=0)


class RunEventsRequest(BaseModel):
    clusters: list[ClusterPayload] = Field(default_factory=list)
    progress: RunProgressPayload | None = None
    operational_alerts: list[OperationalAlertPayload] = Field(default_factory=list)


class RunFinishRequest(BaseModel):
    hosts: list[str] = Field(default_factory=list)
    scanned_targets: list[str] = Field(default_factory=list)
    clusters: list[ClusterPayload] = Field(default_factory=list)
    total_raw_requests: int = Field(default=0, ge=0)
    hidden_params_found: int = Field(default=0, ge=0)
    duration_ms: int = Field(default=0, ge=0)
    stopped_by_user: bool = False


class StandaloneAlertRequest(BaseModel):
    project_slug: str = Field(default="", max_length=100)
    alert: OperationalAlertPayload
