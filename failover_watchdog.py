import concurrent.futures
import datetime
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Optional, Dict, Any, List, Tuple

_SECRET_ENV_PREFIXES = ("RAILWAY_DOMAIN_", "RAILWAY_TOKEN_")
_SECRET_ENV_KEYS = (
    "MONGODB_URI",
    "DISCORD_TOKEN",
    "DISCORD_FAILOVER_WEBHOOK",
    "BACKUP_WEBHOOK_URL",
    "WATCHDOG_DIAG_TOKEN",
)
_DOMAIN_HOST_RE = re.compile(r"^[a-zA-Z0-9.-]+(?::\d{1,5})?$")
_URL_HOST_REDACT_RE = re.compile(r"https?://[^\s/$.?#].[^\s]*", re.IGNORECASE)
_MONGO_URI_REDACT_RE = re.compile(r"mongodb(?:\+srv)?://[^\s]+", re.IGNORECASE)
_DISCORD_WEBHOOK_RE = re.compile(r"^https://(?:discord|discordapp)\.com/api/webhooks/\d+/[A-Za-z0-9._-]+/?$")


def _collect_secret_values() -> List[str]:
    vals: List[str] = []
    for k, v in os.environ.items():
        if not v or len(v.strip()) < 4:
            continue
        if k in _SECRET_ENV_KEYS or k.startswith(_SECRET_ENV_PREFIXES):
            cleaned = v.strip()
            vals.append(cleaned)
            stripped_proto = re.sub(r"^https?://", "", cleaned, flags=re.IGNORECASE).rstrip("/")
            if len(stripped_proto) >= 4:
                vals.append(stripped_proto)
    return sorted(set(vals), key=len, reverse=True)


def _redact_text(text: Any) -> str:
    s = str(text)
    for secret_val in _collect_secret_values():
        if secret_val in s:
            s = s.replace(secret_val, "[REDACTED]")
    s = _MONGO_URI_REDACT_RE.sub("mongodb://[REDACTED]", s)
    s = _URL_HOST_REDACT_RE.sub(lambda m: m.group(0) if "backboard.railway.app" in m.group(0) or "discord.com/api/v10" in m.group(0) else "[REDACTED_URL]", s)
    return s


class _SecretRedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        record.msg = _redact_text(msg)
        record.args = ()
        return True


logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s: %(message)s")
log = logging.getLogger("FailoverWatchdog")
log.addFilter(_SecretRedactionFilter())


def _isolated_railway_env(token_val: str) -> Dict[str, str]:
    safe_env: Dict[str, str] = {"RAILWAY_TOKEN": token_val, "CI": "true"}
    for key in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TMP", "TEMP", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL"):
        val = os.environ.get(key)
        if val:
            safe_env[key] = val
    return safe_env


def get_mongo_collection():
    mongo_uri = os.getenv("MONGODB_URI")
    if not mongo_uri:
        log.error("MONGODB_URI environment variable not found.")
        return None
    try:
        from pymongo import MongoClient
        client = MongoClient(mongo_uri, serverSelectionTimeoutMS=5000)
        db = client["reSwan"]
        return db["cluster_control"]
    except Exception as e:
        log.error(f"Failed to connect to MongoDB Atlas: {_redact_text(e)}")
        return None


def normalize_domain(domain_raw: str) -> str:
    if not domain_raw:
        return ""
    cleaned = domain_raw.strip().strip('"').strip("'")
    if cleaned.startswith("http://"):
        cleaned = cleaned[7:]
    elif cleaned.startswith("https://"):
        cleaned = cleaned[8:]
    cleaned = cleaned.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0].strip()
    if not cleaned or "@" in cleaned or not _DOMAIN_HOST_RE.match(cleaned):
        return ""
    return f"https://{cleaned}"


def send_discord_webhook(webhook_url: Optional[str], embed_data: Dict[str, Any]):
    if not webhook_url or not _DISCORD_WEBHOOK_RE.match(webhook_url.strip()):
        return
    try:
        payload = {
            "username": "Railway Failover Watchdog",
            "avatar_url": "https://raw.githubusercontent.com/railwayapp/brand/master/railway-logo-dark.png",
            "embeds": [embed_data]
        }
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            webhook_url.strip(),
            data=data,
            headers={"Content-Type": "application/json", "User-Agent": "FailoverWatchdog/1.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            log.info(f"Discord webhook notification dispatched (Status {resp.status}).")
    except Exception as e:
        log.error(f"Failed to deliver Discord webhook notification ({type(e).__name__}).")

_WIB_TZ = datetime.timezone(datetime.timedelta(hours=7))

_MODPANEL_STATIC_BUTTONS = [
    {"label": "Warn", "style": 2, "emoji": "⚠️", "custom_id": "modpanel_warn"},
    {"label": "Timeout", "style": 1, "emoji": "⏳", "custom_id": "modpanel_timeout"},
    {"label": "Kick", "style": 4, "emoji": "👢", "custom_id": "modpanel_kick"},
    {"label": "Ban", "style": 4, "emoji": "🔨", "custom_id": "modpanel_ban"},
    {"label": "Unwarn", "style": 3, "emoji": "🛡️", "custom_id": "modpanel_unwarn"},
    {"label": "Untimeout", "style": 3, "emoji": "⏱️", "custom_id": "modpanel_untimeout"},
    {"label": "Unban", "style": 3, "emoji": "🤝", "custom_id": "modpanel_unban"},
    {"label": "Clear Chat", "style": 4, "emoji": "🧹", "custom_id": "modpanel_clear"},
    {"label": "Lock", "style": 4, "emoji": "🔒", "custom_id": "modpanel_lock"},
    {"label": "Unlock", "style": 3, "emoji": "🔓", "custom_id": "modpanel_unlock"},
]

def _discord_rest_json(method: str, path: str, token: str, payload: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    url = f"https://discord.com/api/v10{path}"
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={
            "Authorization": f"Bot {token}",
            "Content-Type": "application/json",
            "User-Agent": "DiscordBot (https://github.com/nanamaulana0407/watchdogii, 1.0)",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read(262144).decode("utf-8")
            return json.loads(raw) if raw else {}
    except Exception as e:
        action_hint = "GuildInfo" if "/guilds/" in path else ("ModPanel" if "/messages/" in path else "REST")
        log.warning(f"[ModPanelSync] Discord {method} {action_hint} gagal ({type(e).__name__}).")
        return None

def _build_watchdog_modpanel_payload(guild_id: str, g_settings: Dict[str, Any], token: str, is_offline: bool) -> Dict[str, Any]:
    guild_info = _discord_rest_json("GET", f"/guilds/{guild_id}?with_counts=true", token) or {}
    guild_name = guild_info.get("name") or f"Server {guild_id}"
    total_members = guild_info.get("approximate_member_count") or "?"
    bot_count = g_settings.get("bot_count") or len(g_settings.get("known_bot_ids") or [])
    human_members = max(0, total_members - bot_count) if isinstance(total_members, int) and isinstance(bot_count, int) else "?"
    trap_count = len(g_settings.get("trigger_channels") or [])
    trap_status = f"`{trap_count}` aktif" if trap_count > 0 else "Nonaktif"

    if is_offline:
        status_line = "🔴 **Offline / Maintenance**"
        accent_color = 0xED4245
    else:
        status_line = "🟢 **Online & Berjalan**"
        accent_color = 0x2ECC71

    now_wib = datetime.datetime.now(_WIB_TZ).strftime("%d/%m/%Y %H:%M:%S")
    text_body = (
        f"# 🛡️ Moderator Control Panel - {guild_name}\n"
        "Statistik real-time mengenai status server dan anggota.\n\n"
        f"**📊 Statistik Server**\n👥 **Member:** `{total_members}` (🧍 `{human_members}` | 🤖 `{bot_count}`)\n\n"
        f"**🌐 Status Sistem**\n{status_line}\n\n"
        f"**🛡️ Keamanan & Moderasi**\n🪤 **Honeypot Trap:** {trap_status}\n\n"
        f"*Terakhir diperbarui: {now_wib} WIB*"
    )

    card_components: List[Dict[str, Any]] = [
        {"type": 12, "items": [{"media": {"url": "https://www.rtmbot.biz.id/costum/images/rtm_x_badut_banner_v2.jpg"}}]},
        {"type": 10, "content": text_body},
        {"type": 14, "spacing": 1, "divider": True},
    ]

    all_buttons = _MODPANEL_STATIC_BUTTONS
    for idx in range(0, len(all_buttons), 5):
        row_items = []
        for btn in all_buttons[idx:idx + 5]:
            row_items.append({
                "type": 2,
                "style": btn["style"],
                "label": btn["label"],
                "custom_id": btn["custom_id"],
                "emoji": {"name": btn["emoji"]},
            })
        card_components.append({"type": 1, "components": row_items})

    return {
        "components": [{"type": 17, "accent_color": accent_color, "components": card_components}],
        "flags": 32768,
        "allowed_mentions": {"parse": ["users", "roles", "everyone"]},
    }

def sync_modpanels_from_watchdog(cluster_col, is_offline: bool):
    if cluster_col is None:
        return
    db = getattr(cluster_col, "database", None)
    if db is None:
        return

    status_col = db["moderation_status"]
    settings_col = db["moderation_settings"]
    now_ts = time.time()

    try:
        status_doc = status_col.find_one({"_id": "data/status.json"}) or {}
    except Exception as e:
        log.warning(f"[ModPanelSync] Gagal membaca moderation_status: {e}")
        return

    manual_raw = str((status_doc.get("data") or {}).get("status", "online")).strip().lower()
    is_manual_offline = manual_raw in ("dnd", "offline")
    was_watchdog_offline = bool(status_doc.get("watchdog_offline", False))

    if is_offline:
        try:
            status_col.update_one(
                {"_id": "data/status.json"},
                {"$set": {"watchdog_offline": True, "watchdog_updated_at": now_ts}},
                upsert=True,
            )
        except Exception as e:
            log.warning(f"[ModPanelSync] Gagal menyimpan watchdog_offline=True: {e}")
    else:
        if not was_watchdog_offline:
            return
        if is_manual_offline:
            try:
                status_col.update_one(
                    {"_id": "data/status.json"},
                    {"$set": {"watchdog_offline": False, "watchdog_updated_at": now_ts}},
                )
            except Exception as e:
                log.warning(f"[ModPanelSync] Gagal membersihkan watchdog_offline: {e}")
            log.info("[ModPanelSync] Bot dikunci Offline manual oleh Owner; ModPanel dibiarkan tetap merah.")
            return

    discord_token = (os.getenv("DISCORD_TOKEN") or "").strip()
    if not discord_token:
        log.warning("[ModPanelSync] DISCORD_TOKEN belum diatur di secrets; skip update visual ModPanel Discord.")
        return

    try:
        settings_doc = settings_col.find_one({"_id": "data/settings.json"}) or {}
    except Exception as e:
        log.warning(f"[ModPanelSync] Gagal membaca moderation_settings: {e}")
        return

    all_settings = settings_doc.get("data") or {}
    if not isinstance(all_settings, dict):
        return

    updated = 0
    for gid, g_cfg in all_settings.items():
        if not isinstance(g_cfg, dict):
            continue
        ch_id = g_cfg.get("mod_panel_channel_id")
        msg_id = g_cfg.get("mod_panel_message_id")
        if not ch_id or not msg_id:
            continue
        payload = _build_watchdog_modpanel_payload(str(gid), g_cfg, discord_token, is_offline=is_offline)
        res = _discord_rest_json("PATCH", f"/channels/{ch_id}/messages/{msg_id}", discord_token, payload)
        if res is not None:
            updated += 1
        time.sleep(0.4)

    if not is_offline and (updated > 0 or not any(isinstance(c, dict) and c.get("mod_panel_channel_id") and c.get("mod_panel_message_id") for c in all_settings.values())):
        try:
            status_col.update_one(
                {"_id": "data/status.json"},
                {"$set": {"watchdog_offline": False, "watchdog_updated_at": now_ts}},
            )
        except Exception as e:
            log.warning(f"[ModPanelSync] Gagal membersihkan watchdog_offline: {e}")

    log.info(f"[ModPanelSync] Berhasil update {updated} ModPanel menjadi {'OFFLINE (Merah)' if is_offline else 'ONLINE (Hijau)'}.")

def probe_health_details(url: str, timeout: int = 10, account_label: str = "Target") -> Tuple[bool, str, Dict[str, Any]]:
    """Probe /health and distinguish active leader ('leader'), 'standby', or 'down'."""
    if not url or not url.startswith("https://"):
        log.warning(f"Health probe to {account_label} skipped (invalid/empty URL).")
        return False, "down", {}
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Railway-Watchdog-Probe/1.0",
        "Accept": "application/json"
    }
    diag_token = (os.getenv("WATCHDOG_DIAG_TOKEN") or "").strip()
    if diag_token:
        headers["X-Watchdog-Token"] = diag_token
    try:
        req = urllib.request.Request(url, headers=headers)
        with urllib.request.urlopen(req, timeout=timeout) as response:
            if response.status == 200:
                raw = response.read(65536).decode("utf-8")
                try:
                    parsed = json.loads(raw)
                    if not isinstance(parsed, dict):
                        parsed = {}
                    if parsed.get("is_leader") is False or parsed.get("status") == "standby" or parsed.get("bot") == "standby":
                        log.info(f"Health probe to {account_label} returned STANDBY (is_leader=False).")
                        return False, "standby", parsed
                    ok = parsed.get("status") == "healthy" or parsed.get("bot") == "online"
                    if not ok:
                        log.warning(f"Health probe to {account_label} returned HTTP 200 without healthy status.")
                        return False, "down", parsed
                    return True, "leader", parsed
                except Exception:
                    ok = "Bot is alive" in raw or "Pong!" in raw
                    if not ok:
                        log.warning(f"Health probe to {account_label} returned HTTP 200 with unexpected body.")
                        return False, "down", {}
                    return True, "leader", {}
            log.warning(f"Health probe to {account_label} failed (HTTP {response.status}).")
            return False, "down", {}
    except urllib.error.HTTPError as e:
        log.warning(f"Health probe to {account_label} failed (HTTPError {e.code}).")
        return False, "down", {}
    except Exception as e:
        log.warning(f"Health probe to {account_label} failed ({type(e).__name__}).")
        return False, "down", {}


def probe_health_endpoint(url: str, timeout: int = 10, account_label: str = "Target") -> bool:
    ok, _, _ = probe_health_details(url, timeout=timeout, account_label=account_label)
    return ok


_ACTIVE_RAILWAY_STATUSES = {"SUCCESS", "DEPLOYING", "INITIALIZING", "BUILDING", "WAITING"}


def enforce_single_active_account(configured: List[int], winner_idx: int, already_stopped: Optional[set] = None) -> List[int]:
    """Ensure no duplicate Railway accounts remain active alongside winner_idx."""
    skip = set(already_stopped or set())
    others = [idx for idx in configured if idx != winner_idx and idx not in skip]
    if not others:
        return []

    def _inspect_other(acc_idx: int) -> Tuple[int, str, Optional[str]]:
        domain = normalize_domain(os.getenv(f"RAILWAY_DOMAIN_{acc_idx}", ""))
        kind = "down"
        if domain:
            _, kind, _ = probe_health_details(f"{domain}/health", timeout=4, account_label=f"DuplicateCheck Account {acc_idx}")
        dep_status = get_account_deployment_status(acc_idx)
        return acc_idx, kind, dep_status

    stopped: List[int] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, len(others))) as pool:
        futures = [pool.submit(_inspect_other, idx) for idx in others]
        for fut in concurrent.futures.as_completed(futures):
            try:
                acc_idx, kind, dep_status = fut.result()
            except Exception:
                continue
            is_running = kind in ("leader", "standby") or (dep_status in _ACTIVE_RAILWAY_STATUSES)
            if is_running:
                log.warning(
                    f"[SingleActive] Account {acc_idx} terdeteksi masih aktif (health={kind}, railway={dep_status}) "
                    f"saat Account {winner_idx} sudah aktif. Menghentikan Account {acc_idx}..."
                )
                if stop_account_deployment(acc_idx):
                    stopped.append(acc_idx)
    return sorted(stopped)

def get_current_commit_sha() -> Optional[str]:
    sha = os.getenv("GITHUB_SHA")
    if sha and len(sha) >= 7:
        return sha
    try:
        out = subprocess.check_output(["git", "rev-parse", "HEAD"], stderr=subprocess.DEVNULL)
        parsed = out.decode("utf-8").strip()
        if parsed:
            return parsed
    except Exception:
        pass
    return None

def trigger_railway_graphql_deploy(token: str, commit_sha: Optional[str] = None) -> Tuple[bool, Optional[str]]:
    endpoint = "https://backboard.railway.app/graphql/v2"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
        "Project-Access-Token": token,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    def execute_query(query_str: str, variables: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        body = {"query": query_str}
        if variables:
            body["variables"] = variables
        try:
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=20) as resp:
                if resp.status == 200:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw)
        except Exception as e:
            log.warning(f"Railway GraphQL request error: {e}")
        return None

    log.info("Querying Railway project token context via GraphQL...")
    token_context = execute_query("query { projectToken { projectId environmentId } }")
    if not token_context or "data" not in token_context or not token_context["data"].get("projectToken"):
        log.warning("Could not resolve projectToken from provided token via GraphQL.")
        return False, None

    project_id = token_context["data"]["projectToken"].get("projectId")
    environment_id = token_context["data"]["projectToken"].get("environmentId")
    if not project_id or not environment_id:
        log.warning("Incomplete projectToken context (missing projectId or environmentId).")
        return False, None

    log.info("Resolved Railway project and environment context.")
    services_query = "query getProject($id: String!) { project(id: $id) { services { edges { node { id name } } } } }"
    project_data = execute_query(services_query, {"id": project_id})
    if not project_data or "data" not in project_data:
        log.warning("Failed to retrieve services for project via GraphQL.")
        return False, None

    edges = project_data.get("data", {}).get("project", {}).get("services", {}).get("edges", [])
    if not edges:
        log.warning("No services found in Railway project.")
        return False, None

    service_id = edges[0]["node"].get("id")
    service_name = edges[0]["node"].get("name", "UnknownService")
    log.info("Targeting Railway service via GraphQL.")

    if commit_sha:
        log.info(f"Triggering serviceInstanceDeployV2 for commit {commit_sha[:7]}...")
        mutation_v2 = (
            "mutation ($serviceId: String!, $environmentId: String!, $commitSha: String!) { "
            "serviceInstanceDeployV2(serviceId: $serviceId, environmentId: $environmentId, commitSha: $commitSha) }"
        )
        res_v2 = execute_query(mutation_v2, {
            "serviceId": service_id,
            "environmentId": environment_id,
            "commitSha": commit_sha
        })
        if res_v2 and not res_v2.get("errors"):
            log.info(f"Railway GraphQL deployV2 mutation succeeded for service {service_name}.")
            return True, service_name
        log.warning(f"serviceInstanceDeployV2 returned error or unhandled response: {res_v2}")

    log.info("Triggering serviceInstanceDeploy mutation from latest GitHub repo push...")
    mutation_v1 = (
        "mutation ($serviceId: String!, $environmentId: String!) { "
        "serviceInstanceDeploy(serviceId: $serviceId, environmentId: $environmentId) }"
    )
    res_v1 = execute_query(mutation_v1, {
        "serviceId": service_id,
        "environmentId": environment_id
    })
    if res_v1 and not res_v1.get("errors"):
        log.info(f"Railway GraphQL serviceInstanceDeploy succeeded for service {service_name}.")
        return True, service_name

    log.warning(f"serviceInstanceDeploy mutation failed: {res_v1}")
    return False, service_name

def trigger_railway_cli_deploy(account_idx: int, token_val: str, service_name: Optional[str] = None) -> bool:
    railway_bin = shutil.which("railway")
    if not railway_bin:
        log.info(f"Railway CLI binary not installed; skipping CLI fallback for Account {account_idx}.")
        return False
    cmd_base = [railway_bin]
    custom_env = _isolated_railway_env(token_val)

    service_args = ["--service", service_name] if service_name and service_name != "UnknownService" else []

    log.info(f"Executing CLI deploy fallback for Account {account_idx} (redeploy --from-source)...")
    try:
        proc_source = subprocess.run(
            cmd_base + ["redeploy", "-y", "--from-source"] + service_args,
            env=custom_env,
            capture_output=True,
            text=True,
            timeout=120
        )
        if proc_source.returncode == 0:
            log.info(f"CLI redeploy --from-source succeeded for Account {account_idx}.")
            return True
    except Exception as e:
        log.warning(f"CLI redeploy --from-source encountered error: {e}")

    log.info(f"Executing CLI deploy fallback for Account {account_idx} (standard redeploy)...")
    try:
        proc_redeploy = subprocess.run(
            cmd_base + ["redeploy", "-y"] + service_args,
            env=custom_env,
            capture_output=True,
            text=True,
            timeout=120
        )
        if proc_redeploy.returncode == 0:
            log.info(f"CLI redeploy succeeded for Account {account_idx}.")
            return True
    except Exception as e:
        log.warning(f"CLI standard redeploy encountered error: {e}")

    log.info(f"Executing CLI deploy fallback for Account {account_idx} (up --detach)...")
    try:
        proc_up = subprocess.run(
            cmd_base + ["up", "--detach", "-y"] + service_args,
            env=custom_env,
            capture_output=True,
            text=True,
            timeout=180
        )
        if proc_up.returncode == 0:
            log.info(f"CLI up --detach succeeded for Account {account_idx}.")
            return True
        log.error(f"CLI up --detach failed (code {proc_up.returncode}) for Account {account_idx}.")
    except Exception as e:
        log.error(f"CLI up --detach encountered error: {e}")

    return False

def trigger_account_deployment(account_idx: int) -> bool:
    token_key = f"RAILWAY_TOKEN_{account_idx}"
    token_val = os.getenv(token_key)
    if not token_val:
        log.error(f"Cannot deploy Account {account_idx}: {token_key} is missing in environment.")
        return False

    # GITHUB_SHA belongs to watchdogii, not the target bot repo; only pin SHA if TARGET_REPO_SHA is set.
    commit_sha = (os.getenv("TARGET_REPO_SHA") or "").strip() or None
    log.info(f"Commencing deployment sequence for Account {account_idx} ({f'Commit: {commit_sha[:7]}' if commit_sha else 'Latest GitHub Push'})...")

    deploy_ok, resolved_service_name = trigger_railway_graphql_deploy(token_val, commit_sha)
    if deploy_ok:
        return True

    log.info(f"Railway Public GraphQL API trigger failed or unavailable. Falling back to Railway CLI for Account {account_idx}...")
    return trigger_railway_cli_deploy(account_idx, token_val, resolved_service_name)

def stop_account_deployment(account_idx: int) -> bool:
    token_key = f"RAILWAY_TOKEN_{account_idx}"
    token_val = os.getenv(token_key)
    if not token_val:
        return False

    log.info(f"Initiating remote stop sequence for inactive Account {account_idx} to conserve Railway credits...")
    endpoint = "https://backboard.railway.app/graphql/v2"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token_val}",
        "Project-Access-Token": token_val,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    def execute_query(query_str: str, variables: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        body = {"query": query_str}
        if variables:
            body["variables"] = variables
        try:
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw)
        except Exception as e:
            log.warning(f"Railway GraphQL request error during stop for Account {account_idx}: {e}")
        return None

    resolved_service_name = None
    try:
        token_context = execute_query("query { projectToken { projectId environmentId } }")
        if token_context and "data" in token_context and token_context["data"].get("projectToken"):
            project_id = token_context["data"]["projectToken"].get("projectId")
            environment_id = token_context["data"]["projectToken"].get("environmentId")
            if project_id and environment_id:
                services_query = "query getProject($id: String!) { project(id: $id) { services { edges { node { id name } } } } }"
                project_data = execute_query(services_query, {"id": project_id})
                edges = project_data.get("data", {}).get("project", {}).get("services", {}).get("edges", []) if project_data else []
                if edges:
                    service_id = edges[0]["node"].get("id")
                    resolved_service_name = edges[0]["node"].get("name")
                    if service_id:
                        deploy_query = (
                            "query ($serviceId: String!, $environmentId: String!) { "
                            "serviceInstance(serviceId: $serviceId, environmentId: $environmentId) { "
                            "latestDeployment { id status } } }"
                        )
                        inst_data = execute_query(deploy_query, {"serviceId": service_id, "environmentId": environment_id})
                        latest = inst_data.get("data", {}).get("serviceInstance", {}).get("latestDeployment") if inst_data else None
                        if latest and latest.get("id"):
                            dep_id = latest["id"]
                            dep_status = latest.get("status", "")
                            if dep_status in ("REMOVED", "FAILED", "CRASHED", "SLEEPING"):
                                return True
                            log.info(f"Stopping active deployment (Status: {dep_status}) on Account {account_idx}...")
                            stop_res = execute_query("mutation ($id: String!) { deploymentStop(id: $id) }", {"id": dep_id})
                            if stop_res and not stop_res.get("errors"):
                                log.info(f"Successfully stopped deployment on Account {account_idx} via deploymentStop.")
                                return True
                            remove_res = execute_query("mutation ($id: String!) { deploymentRemove(id: $id) }", {"id": dep_id})
                            if remove_res and not remove_res.get("errors"):
                                log.info(f"Successfully removed deployment on Account {account_idx} via deploymentRemove.")
                                return True
    except Exception as e:
        log.warning(f"Encountered error stopping Account {account_idx} via GraphQL ({type(e).__name__}).")

    railway_bin = shutil.which("railway")
    if not railway_bin:
        return False
    cmd_base = [railway_bin]
    custom_env = _isolated_railway_env(token_val)
    service_args = ["--service", resolved_service_name] if resolved_service_name and resolved_service_name != "UnknownService" else []

    log.info(f"Falling back to CLI 'railway down' for Account {account_idx}...")
    try:
        proc_down = subprocess.run(
            cmd_base + ["down", "-y"] + service_args,
            env=custom_env,
            capture_output=True,
            text=True,
            timeout=120
        )
        if proc_down.returncode == 0:
            log.info(f"CLI 'railway down' succeeded for Account {account_idx}.")
            return True
        log.warning(f"CLI 'railway down' returned non-zero code ({proc_down.returncode}) for Account {account_idx}.")
    except Exception as e:
        log.error(f"Error invoking CLI 'railway down' for Account {account_idx}: {e}")

    return False

def get_account_deployment_status(account_idx: int) -> Optional[str]:
    token_key = f"RAILWAY_TOKEN_{account_idx}"
    token_val = os.getenv(token_key)
    if not token_val:
        return None

    endpoint = "https://backboard.railway.app/graphql/v2"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token_val}",
        "Project-Access-Token": token_val,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }

    def execute_query(query_str: str, variables: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        body = {"query": query_str}
        if variables:
            body["variables"] = variables
        try:
            req = urllib.request.Request(endpoint, data=json.dumps(body).encode("utf-8"), headers=headers)
            with urllib.request.urlopen(req, timeout=10) as resp:
                if resp.status == 200:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw)
        except Exception:
            pass
        return None

    try:
        token_context = execute_query("query { projectToken { projectId environmentId } }")
        if token_context and "data" in token_context and token_context["data"].get("projectToken"):
            project_id = token_context["data"]["projectToken"].get("projectId")
            environment_id = token_context["data"]["projectToken"].get("environmentId")
            if project_id and environment_id:
                services_query = "query getProject($id: String!) { project(id: $id) { services { edges { node { id name } } } } }"
                project_data = execute_query(services_query, {"id": project_id})
                edges = project_data.get("data", {}).get("project", {}).get("services", {}).get("edges", []) if project_data else []
                if edges:
                    service_id = edges[0]["node"].get("id")
                    if service_id:
                        deploy_query = (
                            "query ($serviceId: String!, $environmentId: String!) { "
                            "serviceInstance(serviceId: $serviceId, environmentId: $environmentId) { "
                            "latestDeployment { id status } } }"
                        )
                        inst_data = execute_query(deploy_query, {"serviceId": service_id, "environmentId": environment_id})
                        latest = inst_data.get("data", {}).get("serviceInstance", {}).get("latestDeployment") if inst_data else None
                        if latest and latest.get("status"):
                            return str(latest["status"])
    except Exception:
        pass
    return None

def grant_leader_handover(col, target_idx: int, ttl_sec: int = 300):
    """Release previous leader_lock and grant failover_claim so target_idx acquires leader immediately on boot."""
    try:
        now_ts = time.time()
        col.update_one(
            {"_id": "cluster_state"},
            {
                "$set": {
                    "leader_lock.last_heartbeat": 0,
                    "leader_lock.holder_instance_id": None,
                    "failover_claim": {
                        "account_index": int(target_idx),
                        "expires_at": now_ts + ttl_sec,
                    },
                    "updated_at": now_ts,
                }
            },
            upsert=True,
        )
        log.info(f"[Handover] Granted immediate leader claim in MongoDB to Account {target_idx} (TTL {ttl_sec}s).")
    except Exception as e:
        log.warning(f"[Handover] Failed to write failover_claim for Account {target_idx}: {e}")


def clear_leader_handover(col):
    try:
        col.update_one(
            {"_id": "cluster_state"},
            {"$unset": {"failover_claim": ""}},
        )
    except Exception:
        pass


def run_watchdog():
    log.info("Starting Railway Multi-Account Failover Watchdog run...")

    col = get_mongo_collection()
    if col is None:
        log.critical("Database connection unavailable. Aborting watchdog cycle.")
        sys.exit(1)

    now = time.time()
    state = col.find_one({"_id": "cluster_state"})
    if not state:
        state = {
            "_id": "cluster_state",
            "active_account_index": 1,
            "failover_history": [],
            "circuit_breaker_locked": False,
            "created_at": now,
            "updated_at": now
        }
        col.insert_one(state)

    webhook_url = os.getenv("DISCORD_FAILOVER_WEBHOOK") or os.getenv("BACKUP_WEBHOOK_URL")
    event_name = os.getenv("GITHUB_EVENT_NAME", "")
    force_reset = os.getenv("RESET_CIRCUIT_BREAKER", "").lower() in ("true", "1")

    if event_name == "workflow_dispatch" or force_reset:
        log.info("Manual workflow dispatch detected. Auto-unlocking Circuit Breaker and resetting failover history.")
        col.update_one(
            {"_id": "cluster_state"},
            {"$set": {"circuit_breaker_locked": False, "failover_history": [], "updated_at": now}}
        )
        state["circuit_breaker_locked"] = False
        state["failover_history"] = []

    if state.get("circuit_breaker_locked", False):
        log.critical("Cluster Circuit Breaker is active. Automated failover locked. Aborting.")
        send_discord_webhook(webhook_url, {
            "title": "🚨 Emergency Circuit Breaker Active",
            "description": "Cluster rotasi saat ini terkunci (ROTATION_LOCKED). Jalankan workflow manual (workflow_dispatch) untuk membuka kunci.",
            "color": 15158332,
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
        })
        sys.exit(1)

    active_idx = int(state.get("active_account_index", 1))
    failover_history: List[float] = state.get("failover_history", [])
    leader_lock = state.get("leader_lock") if isinstance(state.get("leader_lock"), dict) else {}
    lock_acc_raw = leader_lock.get("account_index")
    lock_hb_raw = leader_lock.get("last_heartbeat")
    lock_acc: Optional[int] = int(lock_acc_raw) if isinstance(lock_acc_raw, (int, float, str)) and str(lock_acc_raw).isdigit() else None
    lock_hb_age: Optional[int] = None
    if isinstance(lock_hb_raw, (int, float)) and lock_hb_raw > 0:
        lock_hb_age = max(0, int(now - float(lock_hb_raw)))
        log.info(f"MongoDB cluster_state: active_account_index={active_idx}, leader_lock=Account {lock_acc} (heartbeat {lock_hb_age}s lalu).")

    configured = [
        i for i in range(1, 20)
        if normalize_domain(os.getenv(f"RAILWAY_DOMAIN_{i}", "")) and (os.getenv(f"RAILWAY_TOKEN_{i}") or "").strip()
    ]
    configured_set = set(configured)

    monitor_idx = active_idx
    if lock_acc in configured_set and lock_hb_age is not None and lock_hb_age <= 120 and lock_acc != active_idx:
        log.info(
            f"leader_lock aktif pada Account {lock_acc} (heartbeat {lock_hb_age}s lalu), "
            f"memprioritaskan pemeriksaan Account {lock_acc} sebelum active_account_index={active_idx}."
        )
        monitor_idx = lock_acc

    domain_key = f"RAILWAY_DOMAIN_{monitor_idx}"
    domain_val = os.getenv(domain_key)

    is_healthy = False
    marked_watchdog_offline = False

    norm_active_domain = normalize_domain(domain_val) if domain_val else ""

    if norm_active_domain:
        target_url = f"{norm_active_domain}/health"
        log.info(f"Monitoring Active Account {monitor_idx} (/health)...")

        for attempt in range(1, 4):
            log.info(f"Health check attempt {attempt}/3 on Account {monitor_idx}...")
            ok, kind, _ = probe_health_details(target_url, account_label=f"Account {monitor_idx}")
            if ok:
                is_healthy = True
                log.info(f"Account {monitor_idx} responded healthy on attempt {attempt}.")
                break
            if not marked_watchdog_offline:
                log.warning(f"Attempt {attempt} failed (state={kind}). Immediately setting ModPanel to OFFLINE while retrying...")
                sync_modpanels_from_watchdog(col, is_offline=True)
                marked_watchdog_offline = True
            if attempt < 3:
                log.info("Attempt failed. Waiting 15s before retry triangulation...")
                time.sleep(15)

        if is_healthy:
            if monitor_idx != active_idx:
                log.info(f"Syncing stale active_account_index {active_idx} -> {monitor_idx} in MongoDB.")
                col.update_one(
                    {"_id": "cluster_state"},
                    {"$set": {"active_account_index": monitor_idx, "updated_at": now}}
                )
            stopped_dups = enforce_single_active_account(configured, monitor_idx)
            if stopped_dups:
                log.info(f"[SingleActive] Duplicate active accounts stopped: {stopped_dups}")
            clear_leader_handover(col)
            log.info(f"Account {monitor_idx} is confirmed active and healthy. No failover required.")
            sync_modpanels_from_watchdog(col, is_offline=False)
            sys.exit(0)

        log.warning(f"CRITICAL: Account {monitor_idx} failed all 3 health probe attempts. Commencing Multi-Hop Failover Hunter.")
    else:
        if not configured:
            log.error(f"Missing {domain_key} and no configured Railway accounts found. Cannot execute initial health probe.")
            sync_modpanels_from_watchdog(col, is_offline=True)
            sys.exit(1)
        log.warning(f"Missing {domain_key} in environment (Akun {monitor_idx} dihapus/nonaktif). Mengevaluasi akun aktif tersedia: {configured}")

    rotation_order = state.get("rotation_order")
    if isinstance(rotation_order, list):
        clean_order = [idx for idx in rotation_order if idx in configured_set]
        for idx in configured:
            if idx not in clean_order:
                clean_order.append(idx)
    else:
        clean_order = list(configured)

    if monitor_idx in clean_order:
        curr_pos = clean_order.index(monitor_idx)
        candidate_queue = [clean_order[(curr_pos + offset) % len(clean_order)] for offset in range(1, len(clean_order))]
    else:
        candidate_queue = list(clean_order)

    if lock_acc in configured_set and lock_acc in candidate_queue and lock_hb_age is not None and lock_hb_age <= 120:
        candidate_queue.remove(lock_acc)
        candidate_queue.insert(0, lock_acc)

    log.info(f"Failover candidate sequence to evaluate: {candidate_queue}")

    successful_candidate = None
    triggered_candidates: List[int] = []
    candidate_failure_reasons: Dict[int, str] = {}

    # Always scan all configured candidates (with retry) before deploying a new server.
    for recovery_pass in (1, 2):
        for cand_idx in candidate_queue:
            cand_domain = os.getenv(f"RAILWAY_DOMAIN_{cand_idx}")
            norm_cand_domain = normalize_domain(cand_domain) if cand_domain else ""
            if not norm_cand_domain:
                continue
            cand_health_url = f"{norm_cand_domain}/health"
            log.info(f"[Recovery pass {recovery_pass}/2] Checking if Account {cand_idx} is already online...")
            ok, kind, _ = probe_health_details(cand_health_url, timeout=8, account_label=f"Account {cand_idx}")
            if ok:
                log.info(f"[Recovery] Account {cand_idx} is already online and healthy (leader)! Updating active_account_index.")
                successful_candidate = cand_idx
                candidate_failure_reasons[cand_idx] = "Online (200 OK)"
                break
            if kind == "standby":
                candidate_failure_reasons[cand_idx] = "Standby (bukan leader aktif)"
            if recovery_pass == 1 and lock_acc == cand_idx and lock_hb_age is not None and lock_hb_age <= 60:
                log.warning(f"[Recovery] Account {cand_idx} baru heartbeat di MongoDB ({lock_hb_age}s lalu), namun /health gagal (state={kind}). Pastikan secret RAILWAY_DOMAIN_{cand_idx} sesuai dengan domain Railway Account {cand_idx}!")
        if successful_candidate is not None:
            break
        if recovery_pass == 1 and candidate_queue:
            time.sleep(3)

    if successful_candidate is None and not marked_watchdog_offline:
        sync_modpanels_from_watchdog(col, is_offline=True)
        marked_watchdog_offline = True

    if successful_candidate is None:
        if monitor_idx in configured_set:
            log.info(f"[Handover] Ensuring dead Account {monitor_idx} is stopped before deploying standby/candidate...")
            stop_account_deployment(monitor_idx)

        for cand_idx in candidate_queue:
            cand_domain = os.getenv(f"RAILWAY_DOMAIN_{cand_idx}")
            cand_token = os.getenv(f"RAILWAY_TOKEN_{cand_idx}")
            norm_cand_domain = normalize_domain(cand_domain) if cand_domain else ""
            if not norm_cand_domain or not cand_token:
                log.warning(f"Skipping Candidate Account {cand_idx}: domain or token missing/invalid in environment.")
                candidate_failure_reasons[cand_idx] = "Konfigurasi token/domain tidak valid atau tidak ditemukan"
                continue

            cand_health_url = f"{norm_cand_domain}/health"
            log.info(f"[Hunter] Evaluating Candidate Account {cand_idx}...")

            ok_now, kind_now, _ = probe_health_details(cand_health_url, timeout=6, account_label=f"Account {cand_idx}")
            if ok_now:
                log.info(f"[Hunter] Candidate Account {cand_idx} is already online and healthy!")
                successful_candidate = cand_idx
                candidate_failure_reasons[cand_idx] = "Online (200 OK)"
                break
            if kind_now == "standby":
                log.info(f"[Hunter] Account {cand_idx} is already online in STANDBY; handing over leader claim and waiting for promotion...")
                grant_leader_handover(col, cand_idx)
                promoted = False
                for promo_attempt in range(1, 5):
                    time.sleep(8)
                    ok_promo, kind_promo, _ = probe_health_details(cand_health_url, timeout=8, account_label=f"Account {cand_idx}")
                    if ok_promo:
                        log.info(f"[Hunter] Account {cand_idx} promoted to active LEADER on check {promo_attempt}/4!")
                        promoted = True
                        break
                    log.info(f"[Hunter] Account {cand_idx} promotion check {promo_attempt}/4 state={kind_promo}...")
                if promoted:
                    successful_candidate = cand_idx
                    candidate_failure_reasons[cand_idx] = "Online (200 OK)"
                    break
                log.warning(f"[Hunter] Standby Account {cand_idx} did not promote to leader. Stopping & advancing...")
                clear_leader_handover(col)
                stop_account_deployment(cand_idx)
                candidate_failure_reasons[cand_idx] = "Standby gagal promosi menjadi leader"
                continue

            grant_leader_handover(col, cand_idx)
            log.info(f"[Hunter] Triggering deployment for Candidate Account {cand_idx}...")
            deploy_started = trigger_account_deployment(cand_idx)
            if not deploy_started:
                log.warning(f"[Hunter] Deployment failed to trigger for Candidate Account {cand_idx}. Skipping to next candidate.")
                clear_leader_handover(col)
                candidate_failure_reasons[cand_idx] = "Gagal memicu deployment (Limit saldo atau otentikasi)"
                continue
            triggered_candidates.append(cand_idx)

            log.info(f"[Hunter] Deployment dispatched for Account {cand_idx}. Awaiting initial startup grace period (35s)...")
            time.sleep(35)

            verified = False
            last_railway_status = None
            max_polls = 24
            for poll_attempt in range(1, max_polls + 1):
                log.info(f"[Hunter] Verification probe {poll_attempt}/{max_polls} for Account {cand_idx}...")
                ok_poll, kind_poll, _ = probe_health_details(cand_health_url, timeout=8, account_label=f"Account {cand_idx}")
                if ok_poll:
                    verified = True
                    log.info(f"[Hunter] Candidate Account {cand_idx} VERIFIED HEALTHY (LEADER) on attempt {poll_attempt}!")
                    break
                if kind_poll == "standby":
                    grant_leader_handover(col, cand_idx)

                if poll_attempt % 3 == 0 or poll_attempt >= 12:
                    current_status = get_account_deployment_status(cand_idx)
                    if current_status:
                        last_railway_status = current_status
                        log.info(f"[Hunter] Account {cand_idx} Railway deployment status: {current_status}")
                        if current_status in ("FAILED", "CRASHED"):
                            log.warning(f"[Hunter] Account {cand_idx} deployment reported {current_status}. Menghentikan polling kandidat ini.")
                            break
                        if poll_attempt >= 15 and current_status not in _ACTIVE_RAILWAY_STATUSES and kind_poll != "standby":
                            log.warning(f"[Hunter] Account {cand_idx} status is {current_status}; stopping poll early.")
                            break

                time.sleep(10)

            if verified:
                successful_candidate = cand_idx
                candidate_failure_reasons[cand_idx] = "Online (200 OK)"
                break
            else:
                reason = f"Timeout verifikasi (Status Railway: {last_railway_status or 'Unreachable'})"
                candidate_failure_reasons[cand_idx] = reason
                log.warning(f"[Hunter] Candidate Account {cand_idx} did not respond healthy within verification window ({reason}). Stopping & advancing.")
                clear_leader_handover(col)
                stop_account_deployment(cand_idx)

    if successful_candidate is not None:
        accounts_to_stop = set()
        if active_idx != successful_candidate and active_idx in configured_set:
            accounts_to_stop.add(active_idx)
        if monitor_idx != successful_candidate and monitor_idx in configured_set:
            accounts_to_stop.add(monitor_idx)
        for cand in triggered_candidates:
            if cand != successful_candidate:
                accounts_to_stop.add(cand)

        for old_acc in sorted(accounts_to_stop):
            stop_account_deployment(old_acc)

        stopped_dups = enforce_single_active_account(configured, successful_candidate, already_stopped=accounts_to_stop)
        if stopped_dups:
            log.info(f"[SingleActive] Extra active accounts stopped after failover: {stopped_dups}")

        failover_history.append(now)
        col.update_one(
            {"_id": "cluster_state"},
            {
                "$set": {
                    "active_account_index": successful_candidate,
                    "failover_history": failover_history[-20:],
                    "updated_at": now
                },
                "$unset": {"failover_claim": ""},
            }
        )

        prev_label = monitor_idx if monitor_idx != successful_candidate else active_idx
        cand_domain = os.getenv(f"RAILWAY_DOMAIN_{successful_candidate}", "")
        send_discord_webhook(webhook_url, {
            "title": "✅ Railway Failover Berhasil (Terverifikasi)",
            "description": (
                f"Bot pada **Akun {prev_label}** terdeteksi mati / limit habis.\n"
                f"Sistem otomatis memindahkan operasi dan memverifikasi **Akun {successful_candidate}** kini aktif dan online."
            ),
            "color": 3066993,
            "fields": [
                {"name": "Akun Sebelumnya (Mati)", "value": f"Akun {prev_label}", "inline": True},
                {"name": "Akun Aktif Baru", "value": f"Akun {successful_candidate}", "inline": True},
                {"name": "Domain Aktif", "value": cand_domain, "inline": False},
                {"name": "Verifikasi /health", "value": "HTTP 200 OK (Bot Online)", "inline": True},
                {"name": "Pemicu Deploy", "value": "Railway Public API (GitHub Latest Push)", "inline": True}
            ],
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
        })
        log.info(f"Failover sequence fully succeeded. Active account officially switched to {successful_candidate}.")
        sync_modpanels_from_watchdog(col, is_offline=False)
        sys.exit(0)

    log.critical("CRITICAL: All candidate accounts in the cluster failed to deploy or achieve healthy status.")
    for cand in triggered_candidates:
        stop_account_deployment(cand)
    if not marked_watchdog_offline:
        sync_modpanels_from_watchdog(col, is_offline=True)
    detail_lines = [f"• **Akun {c}**: {candidate_failure_reasons.get(c, 'Gagal verifikasi')}" for c in candidate_queue]
    status_summary = "\n".join(detail_lines)
    send_discord_webhook(webhook_url, {
        "title": "🚨 CRITICAL: Semua Akun Gagal Failover",
        "description": (
            f"Watchdog telah mencoba merotasi ke seluruh akun cadangan ({candidate_queue}), "
            "namun tidak ada satupun akun yang berhasil mencapai status healthy (200 OK).\n\n"
            "**Ringkasan Status Tiap Akun:**\n"
            f"{status_summary}\n\n"
            "**Kemungkinan Penyebab:**\n"
            "1. Sisa saldo kredit pada akun terkait telah habis ($0.00).\n"
            "2. Container crash saat start atau build gagal.\n"
            "3. Konfigurasi token atau domain pada GitHub Secrets bermasalah."
        ),
        "color": 15158332,
        "fields": [
            {"name": "Akun yang Dicoba", "value": ", ".join(f"Akun {c}" for c in candidate_queue), "inline": False},
            {"name": "Status Bot", "value": "OFFLINE", "inline": True},
            {"name": "Tindakan Diperlukan", "value": "Periksa sisa kredit atau log dashboard Railway pada masing-masing akun.", "inline": False}
        ],
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()
    })
    sys.exit(1)

if __name__ == "__main__":
    run_watchdog()
