"""Token accounting coverage: capture, monitoring aggregation, and the no-text invariant."""

import json
import os
import time
import uuid
from types import SimpleNamespace

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from gateway import control
from gateway.db import bootstrap, migrate
from gateway.detection import Detector
from gateway.main import create_app
from gateway.protocol import wire_bytes
from gateway.provider import DemoStream
from gateway.settings import Settings
from gateway.tokens import estimate_tokens, resolve_usage, with_usage_requested
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError


@pytest.fixture(scope="module")
def detector():
    return Detector()


class InlinePool:
    ready = True

    def __init__(self, detector):
        self.detector = detector

    async def start(self):
        pass

    async def close(self):
        pass

    async def analyze(self, messages, dictionaries):
        return self.detector.analyze(messages, dictionaries)


@pytest.fixture
def system(detector):
    url = os.getenv("GATEWAY_TEST_DATABASE_URL")
    if not url:
        pytest.skip("PostgreSQL URL required")
    owner = create_engine(url, hide_parameters=True)
    schema = "test_tokens_" + uuid.uuid4().hex
    with owner.begin() as conn:
        conn.exec_driver_sql(f'CREATE SCHEMA "{schema}"')
    engine = create_engine(url, connect_args={"options": f"-csearch_path={schema}"}, hide_parameters=True)
    settings = Settings(
        database_url=url,
        public_origin="https://admin.test",
        csrf_secret="c" * 32,
        pseudonym_secret="p" * 32,
        identity_secret="i" * 32,
        demo_mode=True,
    )
    migrate(engine)
    initial = bootstrap(engine, settings, "admin", "Strong admin password 2026", "integration-secret" * 3)
    app = create_app(settings, engine=engine, detector_pool=InlinePool(detector))
    calls = []

    def upstream(request):
        calls.append(request)
        return httpx.Response(200, json=completion(request))

    with TestClient(app, base_url="https://admin.test") as client:
        app.state.provider_transport = httpx.MockTransport(upstream)
        yield SimpleNamespace(client=client, engine=engine, app=app, calls=calls, initial=initial)
    engine.dispose()
    with owner.begin() as conn:
        conn.exec_driver_sql(f'DROP SCHEMA "{schema}" CASCADE')
    owner.dispose()


def completion(request, usage=None):
    body = json.loads(request.content)
    payload = {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 1,
        "model": body["model"],
        "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}
        ],
    }
    if usage is not None:
        payload["usage"] = usage
    return payload


def chunk(delta=None, finish=None, usage=None):
    payload = {
        "id": "chatcmpl-test",
        "object": "chat.completion.chunk",
        "created": 1,
        "model": "demo-model",
        "choices": [
            {"index": 0, "delta": delta if delta is not None else {"content": "hi"}, "finish_reason": finish}
        ],
    }
    if usage is not None:
        payload["usage"] = usage
    return payload


def frame(data):
    return b"data: " + (data if isinstance(data, bytes) else wire_bytes(data)) + b"\n\n"


def headers(**claims):
    now = int(time.time())
    token = jwt.encode(
        {"iss": "open-webui", "sub": "demo-user", "iat": now, "exp": now + 300} | claims,
        "i" * 32,
        algorithm="HS256",
    )
    return {
        "Authorization": "Bearer " + "integration-secret" * 3,
        "X-OpenWebUI-User-JWT": token,
        "X-OpenWebUI-Chat-Id": "chat-1",
    }


def post(system, content="hello", stream=False, **extra):
    return system.client.post(
        "/v1/chat/completions",
        headers=headers(),
        json={"model": "demo-model", "messages": [{"role": "user", "content": content}], "stream": stream}
        | extra,
    )


def event(system):
    with system.engine.connect() as conn:
        return dict(
            conn.execute(text("SELECT * FROM audit_events ORDER BY occurred_at DESC LIMIT 1"))
            .mappings()
            .one()
        )


def test_estimate_heuristic_is_deterministic_and_bounded():
    assert estimate_tokens("") == 0
    assert estimate_tokens("a") == 1
    assert estimate_tokens("abcd") == 1
    assert estimate_tokens("abcde") == 1
    assert estimate_tokens("a" * 400) == 100


def test_resolve_usage_prefers_provider_then_estimate_then_none():
    provider = resolve_usage({"prompt_tokens": 3, "completion_tokens": 4}, "x", "y")
    assert provider == {
        "prompt_tokens": 3,
        "completion_tokens": 4,
        "total_tokens": 7,
        "token_source": "provider",
    }
    assert provider["total_tokens"] == provider["prompt_tokens"] + provider["completion_tokens"]
    estimated = resolve_usage(None, "a" * 40, "b" * 20)
    assert estimated == {
        "prompt_tokens": 10,
        "completion_tokens": 5,
        "total_tokens": 15,
        "token_source": "estimated",
    }
    assert resolve_usage({"prompt_tokens": "many"}, "a" * 40, "")["token_source"] == "estimated"
    assert resolve_usage(None, "", "") == {
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "token_source": "none",
    }


def test_stream_options_injected_only_for_streams_without_client_choice():
    base = {"model": "m", "messages": [{"role": "user", "content": "x"}]}
    assert "stream_options" not in with_usage_requested(base)
    assert with_usage_requested(base | {"stream": True})["stream_options"] == {"include_usage": True}
    kept = base | {"stream": True, "stream_options": {"include_usage": False}}
    assert with_usage_requested(kept)["stream_options"] == {"include_usage": False}


def test_non_streaming_usage_is_persisted(system):
    system.app.state.provider_transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200, json=completion(request, {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18})
        )
    )
    assert post(system).status_code == 200
    row = event(system)
    assert (row["prompt_tokens"], row["completion_tokens"], row["total_tokens"]) == (11, 7, 18)
    assert row["token_source"] == "provider"


def test_non_streaming_without_usage_is_estimated(system):
    system.app.state.provider_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=completion(request))
    )
    assert post(system, "alice@example.com").status_code == 200
    row = event(system)
    assert row["token_source"] == "estimated"
    assert row["prompt_tokens"] >= 1 and row["completion_tokens"] >= 1
    assert row["total_tokens"] == row["prompt_tokens"] + row["completion_tokens"]


def test_streaming_injects_stream_options_and_captures_final_usage(system):
    seen = {}

    def upstream(request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=DemoStream(
                [
                    frame(chunk()),
                    frame(chunk(delta={}, finish="stop")),
                    frame(chunk(delta={}, usage={"prompt_tokens": 5, "completion_tokens": 9})),
                    b"data: [DONE]\n\n",
                ]
            ),
        )

    system.app.state.provider_transport = httpx.MockTransport(upstream)
    response = post(system, stream=True)
    assert response.status_code == 200 and response.text.endswith("data: [DONE]\n\n")
    assert seen["body"]["stream_options"] == {"include_usage": True}
    row = event(system)
    assert row["token_source"] == "provider"
    assert (row["prompt_tokens"], row["completion_tokens"], row["total_tokens"]) == (5, 9, 14)


def test_streaming_keeps_client_stream_options(system):
    seen = {}

    def upstream(request):
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            headers={"content-type": "text/event-stream"},
            stream=DemoStream(
                [
                    frame(chunk()),
                    frame(chunk(delta={}, finish="stop")),
                    b"data: [DONE]\n\n",
                ]
            ),
        )

    system.app.state.provider_transport = httpx.MockTransport(upstream)
    assert post(system, stream=True, stream_options={"include_usage": False}).status_code == 200
    assert seen["body"]["stream_options"] == {"include_usage": False}
    assert event(system)["token_source"] == "estimated"


def test_token_source_none_when_nothing_can_be_measured(system):
    with system.engine.begin() as conn:
        event_id = uuid.uuid4()
        identity = conn.execute(
            text("SELECT id FROM external_identities LIMIT 1")
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO audit_events(id,request_id,occurred_at,external_identity_id,integration_id,user_id,"
                "policy_version_id,provider_config_revision,provider_label,state,decision,request_bytes,message_count) "
                "VALUES (:id,:request,now(),:identity,:integration,:user,:policy,1,'Local simulator','completed','ALLOW',10,1)"
            ),
            {
                "id": event_id,
                "request": uuid.uuid4(),
                "identity": identity,
                "integration": uuid.UUID(system.initial["integration_id"]),
                "user": uuid.UUID(system.initial["user_id"]),
                "policy": uuid.UUID(system.initial["policy_version_id"]),
            },
        )
        conn.execute(
            text("UPDATE audit_events SET prompt_tokens=NULL,completion_tokens=NULL,total_tokens=NULL,"
                 "token_source='none' WHERE id=:id"),
            {"id": event_id},
        )
    with system.engine.connect() as conn:
        row = conn.execute(
            text("SELECT prompt_tokens,completion_tokens,total_tokens,token_source FROM audit_events WHERE id=:id"),
            {"id": event_id},
        ).mappings().one()
    assert row == {
        "prompt_tokens": None,
        "completion_tokens": None,
        "total_tokens": None,
        "token_source": "none",
    }


def test_token_columns_hold_only_counts_and_enum_values(system):
    secret = "super-secret-prompt-body"
    system.app.state.provider_transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json=completion(request))
    )
    assert post(system, secret).status_code == 200
    with system.engine.connect() as conn:
        dumped = str(conn.execute(text("SELECT row_to_json(a) FROM audit_events a")).all())
        types = conn.execute(
            text(
                "SELECT data_type FROM information_schema.columns WHERE table_name='audit_events' "
                "AND column_name IN ('prompt_tokens','completion_tokens','total_tokens','token_source') "
                "ORDER BY column_name"
            )
        ).scalars().all()
    assert secret not in dumped
    assert types == ["integer", "integer", "text", "integer"]
    with system.engine.connect() as conn:
        rows = conn.execute(
            text(
                "SELECT prompt_tokens,completion_tokens,total_tokens,token_source FROM audit_events "
                "WHERE token_source IS NOT NULL"
            )
        ).mappings().all()
    assert rows, "at least one accounted event is expected"
    for row in rows:
        assert row["token_source"] in ("provider", "estimated", "none")
        for column in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = row[column]
            assert value is None or (isinstance(value, int) and value >= 0)


def test_token_columns_reject_negative_and_unknown_source(system):
    with system.engine.begin() as conn:
        identity = conn.execute(text("SELECT id FROM external_identities LIMIT 1")).scalar_one()

        def insert(**columns):
            conn.execute(
                text(
                    "INSERT INTO audit_events(id,request_id,occurred_at,external_identity_id,integration_id,user_id,"
                    "policy_version_id,provider_config_revision,provider_label,state,decision,request_bytes,message_count,"
                    "prompt_tokens,completion_tokens,total_tokens,token_source) "
                    "VALUES (:id,:request,now(),:identity,:integration,:user,:policy,1,'Local simulator','completed','ALLOW',10,1,"
                    ":prompt,:completion,:total,:source)"
                ),
                {
                    "id": uuid.uuid4(),
                    "request": uuid.uuid4(),
                    "identity": identity,
                    "integration": uuid.UUID(system.initial["integration_id"]),
                    "user": uuid.UUID(system.initial["user_id"]),
                    "policy": uuid.UUID(system.initial["policy_version_id"]),
                    **columns,
                },
            )

        for columns in (
            {"prompt": -1, "completion": 1, "total": 0, "source": "provider"},
            {"prompt": 1, "completion": 1, "total": 2, "source": "guessed"},
            {"prompt": 1, "completion": 1, "total": 2, "source": None},
            {"prompt": None, "completion": None, "total": None, "source": "provider"},
        ):
            with pytest.raises(DBAPIError):
                insert(**columns)


def admin_login(system):
    response = system.client.post(
        "/admin/api/auth/login",
        headers={"Origin": "https://admin.test"},
        json={"username": "admin", "password": "Strong admin password 2026"},
    )
    assert response.status_code == 200, response.text
    return {"Origin": "https://admin.test", "X-CSRF-Token": response.json()["csrf_token"]}


def seed(system, rows):
    with system.engine.begin() as conn:
        identity = conn.execute(text("SELECT id FROM external_identities LIMIT 1")).scalar_one()
        for row in rows:
            event_id = uuid.uuid4()
            conn.execute(
                text(
                    "INSERT INTO audit_events(id,request_id,occurred_at,external_identity_id,integration_id,user_id,"
                    "policy_version_id,provider_config_revision,provider_label,state,decision,model,request_bytes,message_count,"
                    "prompt_tokens,completion_tokens,total_tokens,token_source) "
                    "VALUES (:id,:request,now()-(:days * interval '1 day'),:identity,:integration,:user,:policy,1,"
                    "'Local simulator','completed',:decision,:model,10,1,:prompt,:completion,:total,:source)"
                ),
                {
                    "id": event_id,
                    "request": uuid.uuid4(),
                    "days": row.get("days", 0),
                    "identity": identity,
                    "integration": uuid.UUID(system.initial["integration_id"]),
                    "user": uuid.UUID(system.initial["user_id"]),
                    "policy": uuid.UUID(system.initial["policy_version_id"]),
                    "decision": row.get("decision", "ALLOW"),
                    "model": row.get("model", "demo-model"),
                    "prompt": row["prompt"],
                    "completion": row["completion"],
                    "total": row["total"],
                    "source": row["source"],
                },
            )


def test_monitoring_aggregates_totals_and_sources(system):
    admin_login(system)
    seed(
        system,
        [
            {"prompt": 10, "completion": 5, "total": 15, "source": "provider", "model": "m-a"},
            {"prompt": 20, "completion": 4, "total": 24, "source": "estimated", "model": "m-b"},
            {"prompt": 1, "completion": 1, "total": 2, "source": "provider", "model": "m-a"},
        ],
    )
    response = system.client.get("/admin/api/monitoring/tokens", params={"group_by": "model"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["group_by"] == "model"
    assert body["totals"]["requests"] == 3
    assert body["totals"]["prompt_tokens"] == 31
    assert body["totals"]["completion_tokens"] == 10
    assert body["totals"]["total_tokens"] == 41
    assert body["token_source_breakdown"] == {"provider": 2, "estimated": 1}
    assert body["estimated_share"] == pytest.approx(1 / 3)
    series = {point["key"]: point for point in body["series"]}
    assert series["m-a"] == {
        "key": "m-a",
        "requests": 2,
        "prompt_tokens": 11,
        "completion_tokens": 6,
        "total_tokens": 17,
    }
    assert series["m-b"]["total_tokens"] == 24


@pytest.mark.parametrize("group_by", ["day", "model", "user", "decision", "integration"])
def test_monitoring_supports_every_grouping(system, group_by):
    admin_login(system)
    seed(system, [{"prompt": 4, "completion": 6, "total": 10, "source": "provider"}])
    body = system.client.get(
        "/admin/api/monitoring/tokens", params={"group_by": group_by}
    ).json()
    assert len(body["series"]) == 1
    assert body["series"][0]["total_tokens"] == 10


def test_monitoring_respects_date_range_and_retention(system):
    admin_login(system)
    seed(
        system,
        [
            {"prompt": 5, "completion": 5, "total": 10, "source": "provider", "days": 0},
            {"prompt": 7, "completion": 7, "total": 14, "source": "provider", "days": 3},
            {"prompt": 9, "completion": 9, "total": 18, "source": "provider", "days": 400},
        ],
    )
    body = system.client.get("/admin/api/monitoring/tokens").json()
    # The 400-day-old event is outside the retention window and must not appear.
    assert body["totals"]["requests"] == 2
    assert body["totals"]["total_tokens"] == 24
    narrow = system.client.get(
        "/admin/api/monitoring/tokens",
        params={"from": "2020-01-01T00:00:00Z", "to": "2020-01-02T00:00:00Z"},
    ).json()
    assert narrow["totals"] == {
        "requests": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "total_tokens": 0,
    }
    assert narrow["series"] == []
    assert narrow["token_source_breakdown"] == {}
    assert narrow["estimated_share"] == 0.0
    invalid = system.client.get(
        "/admin/api/monitoring/tokens",
        params={"from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"},
    )
    assert invalid.status_code == 400
    assert invalid.json()["error"]["code"] == "invalid_time_range"
    naive = system.client.get(
        "/admin/api/monitoring/tokens", params={"from": "2026-01-01T00:00:00"}
    )
    assert naive.status_code == 400
    assert system.client.get("/admin/api/monitoring/tokens", params={"group_by": "nope"}).status_code == 400


def test_statistics_reports_token_totals(system):
    admin_login(system)
    seed(
        system,
        [
            {"prompt": 3, "completion": 2, "total": 5, "source": "provider"},
            {"prompt": 6, "completion": 1, "total": 7, "source": "estimated"},
        ],
    )
    body = system.client.get(
        "/admin/api/statistics",
        params={"from": "2020-01-01T00:00:00Z", "to": "2030-01-01T00:00:00Z"},
    ).json()
    assert body["tokens"] == {"prompt_tokens": 9, "completion_tokens": 3, "total_tokens": 12}
    assert body["token_source_breakdown"] == {"provider": 1, "estimated": 1}


def test_audit_listing_and_exports_carry_token_columns(system):
    admin_login(system)
    seed(system, [{"prompt": 8, "completion": 2, "total": 10, "source": "provider", "model": "m-export"}])
    item = system.client.get("/admin/api/audit").json()["items"][0]
    assert item["prompt_tokens"] == 8
    assert item["completion_tokens"] == 2
    assert item["total_tokens"] == 10
    assert item["token_source"] == "provider"

    csv_text = system.client.get("/admin/api/audit/export", params={"format": "csv"}).text
    header = csv_text.splitlines()[0].split(",")
    for column in ("prompt_tokens", "completion_tokens", "total_tokens", "token_source"):
        assert column in header

    jsonl = system.client.get("/admin/api/audit/export", params={"format": "jsonl"}).text.strip()
    record = json.loads(jsonl.splitlines()[0])
    assert record["total_tokens"] == 10
    assert record["token_source"] == "provider"


def test_monitoring_group_allowlist_has_no_free_form_sql():
    for expression in control.MONITORING_GROUPS.values():
        assert ";" not in expression and "--" not in expression
