import json
import os
import sqlite3
import threading
import time
import urllib.request
from pathlib import Path

import docker

from drivers.docker_driver import DeploySpec, DockerDeploymentDriver


DB_PATH = os.getenv("AGENTIS_DB", "/data/agentis.db")
CALLBACK_URL = os.getenv("AGENTIS_CALLBACK_URL", "http://agentis:8080")


def internal_token() -> str:
    """Token created by the control plane on the shared data volume."""
    try:
        return (Path(DB_PATH).parent / ".internal-token").read_text(encoding="utf-8").strip()
    except OSError:
        return ""


def dispatch_event(event: str, runtime_id: str, details: dict) -> None:
    payload = json.dumps({"event": event, "runtime_id": runtime_id,
                          "timestamp": now_sql(), "details": details}).encode()
    def _fire() -> None:
        try:
            req = urllib.request.Request(
                f"{CALLBACK_URL}/api/webhook-event",
                data=payload,
                headers={"Content-Type": "application/json", "X-Internal-Token": internal_token()},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=4)
        except Exception:
            pass
    threading.Thread(target=_fire, daemon=True).start()
BUILD_CONTEXT_ROOT = Path(os.getenv("AGENTIS_RUNTIME_BUILD_CONTEXT_ROOT", "/workspace"))
IMAGE_BUILD_CONTEXTS = {
    "agentis-runtime-http-gateway:latest": BUILD_CONTEXT_ROOT / "runtime-http-gateway",
    "agentis-generic-runtime:latest": BUILD_CONTEXT_ROOT / "runtime-generic",
    "agentis-runtime-shell:latest": BUILD_CONTEXT_ROOT / "runtime-shell",
    "agentis-runtime-openapi:latest": BUILD_CONTEXT_ROOT / "runtime-openapi",
    "agentis-runtime-mcp-proxy:latest": BUILD_CONTEXT_ROOT / "runtime-mcp-proxy",
}


def now_sql() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


def audit(conn: sqlite3.Connection, action: str, target_id: str, details: str = "{}") -> None:
    conn.execute(
        "INSERT INTO audit_log(actor, action, target_type, target_id, details_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
        ("operator", action, "runtime", target_id, details, now_sql()),
    )


def audit_json(conn: sqlite3.Connection, action: str, target_id: str, details: dict) -> None:
    audit(conn, action, target_id, json.dumps(details))


def log(conn: sqlite3.Connection, runtime_id: str, message: str, level: str = "info") -> None:
    conn.execute(
        "INSERT INTO runtime_logs(runtime_id, level, message, created_at) VALUES (?, ?, ?, ?)",
        (runtime_id, level, message, now_sql()),
    )


def resource_overrides(config_mount: str | None) -> dict:
    """Optional per-runtime resource limits from <config>/resources.json.

    Keys (all optional): mem_limit ("2g"), cpus (2 or 2.0), tmpfs_size ("512m").
    They land in DeploySpec.security_context, which the driver merges over the
    hardened baseline — absent file means the baseline limits stay in force.
    """
    if not config_mount:
        return {}
    path = Path(config_mount) / "resources.json"
    if not path.exists():
        return {}
    try:
        res = json.loads(path.read_text(encoding="utf-8")) or {}
    except (OSError, json.JSONDecodeError):
        return {}
    overrides: dict = {}
    if res.get("mem_limit"):
        overrides["mem_limit"] = str(res["mem_limit"])
    if res.get("cpus"):
        overrides["nano_cpus"] = int(float(res["cpus"]) * 1_000_000_000)
    if res.get("tmpfs_size"):
        overrides["tmpfs"] = {"/tmp": f"rw,noexec,nosuid,size={res['tmpfs_size']}"}
    return overrides


def build_deploy_spec(runtime: sqlite3.Row) -> DeploySpec:
    return DeploySpec(
        server_id=runtime["id"],
        name=runtime["name"],
        runtime_class=runtime["runtime_class"],
        runtime_image=runtime["image"],
        config_mount=runtime["config_path"],
        security_context=resource_overrides(runtime["config_path"]),
    )


def run_action(driver: DockerDeploymentDriver, conn: sqlite3.Connection, request: sqlite3.Row) -> None:
    action = request["action"]
    runtime_id = request["runtime_id"]

    runtime = conn.execute("SELECT * FROM runtimes WHERE id = ?", (runtime_id,)).fetchone()
    if not runtime:
        raise RuntimeError(f"runtime not found: {runtime_id}")

    if action in {"deploy", "redeploy"}:
        config_path = runtime["config_path"]
        if not config_path or not Path(config_path).exists():
            raise RuntimeError(f"config path missing or not found: {config_path}")
        log(conn, runtime_id, f"Deploying runtime container from {config_path}")
        conn.commit()  # no open write transaction during Docker calls: it would lock the control plane out
        status = driver.apply(build_deploy_spec(runtime))
        conn.execute(
            "UPDATE runtimes SET status = ?, endpoint_url = ?, container_name = ?, last_error = NULL, updated_at = ? WHERE id = ?",
            (status.state, status.endpoint_url, status.container_name, now_sql(), runtime_id),
        )
        log(conn, runtime_id, f"Runtime started at {status.endpoint_url}")
        audit_json(conn, "deploy_runtime", runtime_id, {"container": status.container_name, "endpoint": status.endpoint_url})

    elif action == "rebuild_redeploy":
        image = runtime["image"]
        context_path = IMAGE_BUILD_CONTEXTS.get(image)
        if context_path is None:
            raise RuntimeError(f"no build context configured for image: {image}")
        if not context_path.exists():
            raise RuntimeError(f"build context missing for {image}: {context_path}")
        log(conn, runtime_id, f"Building runtime image {image}")
        conn.commit()
        driver.build_image(context_path, image)
        log(conn, runtime_id, f"Image rebuilt: {image}")
        conn.commit()
        config_path = runtime["config_path"]
        if not config_path or not Path(config_path).exists():
            raise RuntimeError(f"config path missing: {config_path}")
        status = driver.apply(build_deploy_spec(runtime))
        conn.execute(
            "UPDATE runtimes SET status = ?, endpoint_url = ?, container_name = ?, last_error = NULL, updated_at = ? WHERE id = ?",
            (status.state, status.endpoint_url, status.container_name, now_sql(), runtime_id),
        )
        log(conn, runtime_id, f"Runtime redeployed at {status.endpoint_url}")
        audit_json(conn, "rebuild_redeploy", runtime_id, {"image": image, "endpoint": status.endpoint_url})

    elif action == "stop":
        status = driver.stop(runtime_id)
        conn.execute(
            "UPDATE runtimes SET status = ?, updated_at = ? WHERE id = ?",
            (status.state, now_sql(), runtime_id),
        )
        log(conn, runtime_id, "Runtime stopped")
        audit_json(conn, "stop_runtime", runtime_id, {"container": status.container_name})

    elif action == "start":
        status = driver.start(runtime_id)
        conn.execute(
            "UPDATE runtimes SET status = ?, endpoint_url = ?, updated_at = ? WHERE id = ?",
            (status.state, status.endpoint_url, now_sql(), runtime_id),
        )
        log(conn, runtime_id, "Runtime started")
        audit_json(conn, "start_runtime", runtime_id, {"container": status.container_name})

    elif action == "restart":
        status = driver.restart(runtime_id)
        conn.execute(
            "UPDATE runtimes SET status = ?, endpoint_url = ?, updated_at = ? WHERE id = ?",
            (status.state, status.endpoint_url, now_sql(), runtime_id),
        )
        log(conn, runtime_id, "Runtime restarted")
        audit_json(conn, "restart_runtime", runtime_id, {"container": status.container_name})

    elif action == "delete":
        status = driver.delete(runtime_id)
        conn.execute(
            "UPDATE runtimes SET status = ?, endpoint_url = NULL, container_name = NULL, updated_at = ? WHERE id = ?",
            (status.state, now_sql(), runtime_id),
        )
        log(conn, runtime_id, "Runtime deleted")
        audit_json(conn, "delete_runtime", runtime_id, {})

    elif action == "health":
        status = driver.status(runtime_id)
        conn.execute(
            "UPDATE runtimes SET status = ?, last_error = ?, updated_at = ? WHERE id = ?",
            (status.state, status.last_error, now_sql(), runtime_id),
        )
        log(conn, runtime_id, f"Health check: {status.state}")
        audit_json(conn, "health_refresh", runtime_id, {"state": status.state, "error": status.last_error})

    elif action == "reload":
        result = driver.reload_config(runtime_id)
        conn.execute(
            "UPDATE runtimes SET last_error = NULL, updated_at = ? WHERE id = ?",
            (now_sql(), runtime_id),
        )
        log(conn, runtime_id, f"Config reloaded: {result.get('tools', '?')} tools")
        audit_json(conn, "reload_runtime", runtime_id, result)

    elif action == "logs":
        lines = driver.container_logs(runtime_id)
        for line in lines:
            log(conn, runtime_id, f"container: {line[:1000]}")
        audit_json(conn, "sync_logs", runtime_id, {"lines": len(lines)})

    else:
        raise RuntimeError(f"unknown action: {action}")


def run_image_build(driver: DockerDeploymentDriver, conn: sqlite3.Connection, request: sqlite3.Row) -> None:
    build_id = request["id"]
    image = request["image"]
    context_path = Path(request["context_path"])
    if not context_path.exists():
        raise RuntimeError(f"build context missing: {context_path}")
    log(conn, build_id, f"Building runtime image {image} from {context_path}")
    conn.commit()
    driver.build_image(context_path, image)
    log(conn, build_id, f"Runtime image built: {image}")
    audit_json(conn, "build_runtime_image", build_id, {"image": image, "context": str(context_path)})


def drop_class_of_failed_build(conn: sqlite3.Connection, request: sqlite3.Row) -> None:
    """A runtime class created for an image that never got built would only offer a broken deploy."""
    image = request["image"]
    if conn.execute(
        "SELECT 1 FROM runtime_image_builds WHERE image = ? AND status = 'done' "
        "UNION SELECT 1 FROM runtimes WHERE image = ? AND status != 'deleted'",
        (image, image),
    ).fetchone():
        return
    conn.execute(
        "DELETE FROM runtime_classes WHERE name = ? AND runtime_image = ? AND description LIKE 'Custom runtime image built%'",
        (request["runtime_class"], image),
    )


def remove_deleted_builds(driver: DockerDeploymentDriver, conn: sqlite3.Connection) -> None:
    builds = conn.execute("SELECT * FROM runtime_image_builds WHERE status = 'deleting'").fetchall()
    for build in builds:
        conn.commit()
        try:
            shared = conn.execute(
                "SELECT 1 FROM runtime_image_builds WHERE image = ? AND id != ? AND status != 'deleting'",
                (build["image"], build["id"]),
            ).fetchone()
            if not shared:
                driver.remove_image(build["image"])
            conn.execute("DELETE FROM runtime_image_builds WHERE id = ?", (build["id"],))
            audit_json(conn, "remove_runtime_image", build["id"], {"image": build["image"]})
        except Exception as exc:
            conn.execute(
                "UPDATE runtime_image_builds SET status = ?, error = ?, updated_at = ? WHERE id = ?",
                ("failed", f"image removal failed: {exc}", now_sql(), build["id"]),
            )


def sync_runtime_statuses(driver: DockerDeploymentDriver, conn: sqlite3.Connection) -> None:
    statuses = driver.sync_statuses()
    status_by_id = {s.server_id: s for s in statuses}
    runtimes = conn.execute(
        "SELECT id FROM runtimes WHERE container_name IS NOT NULL"
    ).fetchall()
    for runtime in runtimes:
        runtime_id = runtime["id"]
        if runtime_id in status_by_id:
            conn.execute(
                "UPDATE runtimes SET status = ?, updated_at = ? WHERE id = ?",
                (status_by_id[runtime_id].state, now_sql(), runtime_id),
            )
        else:
            conn.execute(
                "UPDATE runtimes SET status = ?, container_name = NULL, endpoint_url = NULL, updated_at = ? WHERE id = ?",
                ("missing", now_sql(), runtime_id),
            )
            dispatch_event("health_failed", runtime_id, {"state": "missing"})


def loop() -> None:
    client = docker.from_env()
    driver = DockerDeploymentDriver(client)
    while True:
        try:
            with connect() as conn:
                sync_runtime_statuses(driver, conn)
                requests = conn.execute(
                    "SELECT * FROM deployment_requests WHERE status = 'pending' ORDER BY id LIMIT 5"
                ).fetchall()
                for request in requests:
                    runtime_id = request["runtime_id"]
                    conn.execute(
                        "UPDATE deployment_requests SET status = ?, updated_at = ? WHERE id = ?",
                        ("running", now_sql(), request["id"]),
                    )
                    conn.commit()
                    try:
                        run_action(driver, conn, request)
                        conn.execute(
                            "UPDATE deployment_requests SET status = ?, updated_at = ? WHERE id = ?",
                            ("done", now_sql(), request["id"]),
                        )
                    except Exception as exc:
                        conn.execute(
                            "UPDATE deployment_requests SET status = ?, error = ?, updated_at = ? WHERE id = ?",
                            ("failed", str(exc), now_sql(), request["id"]),
                        )
                        conn.execute(
                            "UPDATE runtimes SET status = ?, last_error = ?, updated_at = ? WHERE id = ?",
                            ("failed", str(exc), now_sql(), runtime_id),
                        )
                        log(conn, runtime_id, f"Action failed: {exc}", "error")
                        audit(conn, "action_failed", runtime_id, json.dumps({"error": str(exc)}))
                        dispatch_event("runtime_failed", runtime_id, {"error": str(exc), "action": request["action"]})

                image_builds = conn.execute(
                    "SELECT * FROM runtime_image_builds WHERE status = 'pending' ORDER BY created_at LIMIT 2"
                ).fetchall()
                for image_build in image_builds:
                    build_id = image_build["id"]
                    conn.execute(
                        "UPDATE runtime_image_builds SET status = ?, updated_at = ? WHERE id = ?",
                        ("running", now_sql(), build_id),
                    )
                    conn.commit()
                    try:
                        run_image_build(driver, conn, image_build)
                        conn.execute(
                            "UPDATE runtime_image_builds SET status = ?, error = NULL, updated_at = ? WHERE id = ?",
                            ("done", now_sql(), build_id),
                        )
                    except Exception as exc:
                        conn.execute(
                            "UPDATE runtime_image_builds SET status = ?, error = ?, updated_at = ? WHERE id = ?",
                            ("failed", str(exc), now_sql(), build_id),
                        )
                        log(conn, build_id, f"Image build failed: {exc}", "error")
                        audit(conn, "build_failed", build_id, json.dumps({"error": str(exc)}))
                        drop_class_of_failed_build(conn, image_build)

                remove_deleted_builds(driver, conn)
                conn.commit()
        except Exception:
            time.sleep(5)
        time.sleep(2)


if __name__ == "__main__":
    loop()
