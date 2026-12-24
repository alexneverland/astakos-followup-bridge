"""Hermes registration and owner-facing Bridge commands."""

from dataclasses import replace
import re
import threading

from .candidates import CATEGORIES, CandidateProcessor, LEVELS, automatic_creation_authorized, current_grant
from .candidate_rules import is_owner_scheduled_recheck
from .bridge_store import (
    OPEN_STATUSES, TRIGGER_KINDS, TimezoneDatabaseUnavailableError, normalize_utc_iso, validate_timezone,
)
from .companion import CHANNELS, PLUGIN_ID, Companion, SetupNeeded, public_item
from .gate import event_delivery_expired, event_policy_expired
from .review import ReviewQueue, canonical
from .secrets import contains_secret

JOB_NAME = "Astakos Follow-up Bridge (shadow)"
SCHEDULE = "*/5 * * * *"
SCRIPT = "bridge-tick.py"
PROFILE_OWNER = "bridge_owner"
ID = re.compile(r"[A-Za-z0-9._:-]{1,160}")
FIELDS = {
    "id": {"type": "string", "maxLength": 160},
    "fact_id": {"type": "string", "maxLength": 160, "description": "ID of an existing authorized fact; never create a parallel plain memory just to obtain this ID."},
    "expected_revision": {"type": "integer", "minimum": 1},
    "title": {"type": "string", "maxLength": 300},
    "trigger_kind": {"enum": sorted(TRIGGER_KINDS)},
    "next_eval_at": {"type": "string", "maxLength": 40, "description": "Explicit recheck time, ISO 8601 with offset."},
    "deadline": {"type": "string", "maxLength": 40, "description": "Optional hard expiry, strictly after the recheck. Never use an expected reply/arrival (ETA) or event date as a deadline."},
    "manual_override": {"type": "boolean", "description": "True only when the owner explicitly requests a manually managed follow-up instead of the automatic lifecycle. Never infer this from an ordinary request to check later."},
    "clear_deadline": {"type": "boolean"},
    "condition": {"type": "object", "description": "Optional deterministic binding and dependency rules."},
    "dependency_followup_id": {"type": "string", "maxLength": 160},
    "dependency_fact_id": {"type": "string", "maxLength": 160},
}
TOOLS = {
    "create": ("Manual expert operation for an existing fact, not ordinary pending items or requests to check later. "
               "When automatic creation is authorized, let the Memory curator write one followup_v1 fact and Bridge enroll according to the owner grant. "
               "Do not create a plain event or a duplicate memory to call this tool. Manual creation does not enroll scheduled review. "
               "Only use manual_override when the owner explicitly asks for manual management.",
               ("fact_id", "title", "trigger_kind", "next_eval_at"),
               ("deadline", "condition", "dependency_followup_id", "dependency_fact_id", "manual_override")),
    "view": ("View authorized follow-ups or one follow-up by ID.", (), ("id",)),
    "confirm_schedule": (
        "Verify automatic Bridge enrollment for the exact Memory receipt just committed by "
        "astakos_schedule_reminder in this same owner turn. Performs at most one ordinary bounded "
        "candidate reconciliation pass under existing grants. Never sends a notification or grants "
        "permission. Use only after that explicit scheduling tool, not on normal chat or implicit reminders. "
        "Enrollment is not a guarantee of exact delivery time; existing quiet hours and polling still apply.",
        ("fact_id", "expected_revision"), ()),
    "update": ("Change an open follow-up's evaluation time or deadline.", ("id",),
               ("next_eval_at", "deadline", "clear_deadline")),
    "resolve": ("Complete a follow-up when the owner confirms the outcome.", ("id",), ()),
    "cancel": ("Cancel an open follow-up as requested by the owner.", ("id",), ()),
}


def create_paused_job(create_job):
    """The catalog blueprint API cannot express script, no_agent or paused fields."""
    return create_job(
        prompt=None, schedule=SCHEDULE, name=JOB_NAME, script=SCRIPT,
        deliver="local", failure_deliver="local", no_agent=True, paused=True,
        catch_up=False, attach_to_session=False, timezone="Europe/Athens",
    )


def safe_result(result):
    allowed = ("id", "followup_id", "status", "reason", "new_status")
    return {
        key: value for key in allowed if isinstance(value := result.get(key), str)
        and ID.fullmatch(value) and not contains_secret(value)
    }


def visible_item(row, runner, ctx):
    fact = runner.astakos_client.get_authorized_fact(
        row["bound_fact_id"], ctx, delivery_channel=row["delivery_channel"],
    )
    if (
        fact is None or fact["revision"] != row["bound_revision"]
        or fact["content_sha256"] != row["bound_content_sha256"]
        or (row["bound_structured_sha256"] and fact["structured_sha256"] != row["bound_structured_sha256"])
    ):
        return {"id": row["id"], "status": row["status"]}
    return public_item(row)


def validate_args(operation, args):
    _, required, optional = TOOLS[operation]
    if type(args) is not dict or not set(required) <= args.keys() <= set(required + optional):
        raise ValueError("invalid_arguments")
    if operation == "update" and (
        (not {"next_eval_at", "deadline"} & args.keys() and args.get("clear_deadline") is not True)
        or ("deadline" in args and args.get("clear_deadline") is True)
    ):
        raise ValueError("invalid_schedule_update")
    for key, value in args.items():
        field = FIELDS[key]
        if key == "condition":
            if (type(value) is not dict or not value.keys() <= {"binding", "dependency", "category"}
                    or len(canonical(value)) > 8192):
                raise ValueError("invalid_condition")
        elif key == "expected_revision":
            if type(value) is not int or value < 1:
                raise ValueError("invalid_revision")
        elif key in {"clear_deadline", "manual_override"}:
            if type(value) is not bool:
                raise ValueError("invalid_arguments")
        elif not isinstance(value, str) or not value.strip() or len(value) > field.get("maxLength", 64):
            raise ValueError("invalid_arguments")
        elif key.endswith("id") and (not ID.fullmatch(value) or contains_secret(value)):
            raise ValueError("invalid_id")


def confirm_schedule(args, config, ctx, store, runner, *, policy_loader=None):
    """Reuse the normal candidate path; do not send or create a manual bypass."""
    fid, rev = args["fact_id"], args["expected_revision"]

    def current_fact():
        fact = runner.astakos_client.get_authorized_fact(fid, ctx, delivery_channel=config.channel)
        if (not fact or fact.get("owner_user_id") != ctx.owner_user_id
                or fact.get("revision") != rev or not is_owner_scheduled_recheck(fact)):
            return None
        return fact

    def matching_row(fact, grant):
        if not fact or not grant:
            return None
        # The scheduler remains scoped to its real configured delivery channel.
        # A Desktop owner may verify only the same receipt and a row also
        # readable under their own interactive context.
        scope = (replace(config.cron_context(), candidate_grant=grant)
                 if ctx.verified_channel == "desktop" else
                 replace(ctx, scheduled_review_only=True, candidate_grant=grant))
        rows = store.list_followups(ctx=scope, bound_fact_id=fid, channel=config.channel, limit=2)
        if len(rows) != 1:
            return None
        row = rows[0]
        if ctx.verified_channel == "desktop" and store.get_followup(
                row["id"], ctx=ctx, channel=config.channel) is None:
            return None
        if (row["status"] != "active" or row["bound_revision"] != rev
                or row["bound_content_sha256"] != fact["content_sha256"]
                or row["bound_structured_sha256"] != fact["structured_sha256"]):
            return None
        return row

    def receipt(fact, grant):
        row = matching_row(fact, grant)
        if (not row or int(row["sends_count"] or 0) >= int(row["max_sends"] or 0)
                or store.has_pending_restore_divergence(row["id"], ctx=ctx)):
            return None
        if event_policy_expired(row["condition"], runner._now()):
            return {"status": "not_enrolled", "reason": "event_policy_boundary_passed"}
        if event_delivery_expired(row["condition"], runner._now()):
            return {"status": "not_enrolled", "reason": "event_delivery_boundary_passed"}
        return {"status": "enrolled", "id": row["id"], "fact_id": fid, "revision": rev,
                "next_eval_at": row["next_eval_at_utc"],
                "delivery_channel": row["delivery_channel"],
                "live_delivery_authorized": bool(config.cron_enabled and config.live_grant(store))}

    fact = current_fact()
    if not fact:
        return {"status": "rejected", "reason": "schedule_unavailable_or_stale"}
    if not config.cron_enabled:
        return {"status": "not_enrolled", "reason": "scheduler_disabled"}
    processor = CandidateProcessor(config, config.cron_context(), store, runner.astakos_client,
                                   policy_loader=policy_loader, gate_policy=runner.gate.policy)
    diagnostics = processor.diagnostics()
    grant = current_grant(config, store)
    if not grant or diagnostics["level"] < LEVELS["enroll"]:
        return {"status": "not_enrolled", "reason": "automatic_enrollment_not_authorized"}
    result = receipt(fact, grant)
    if result:
        return result
    if not fact.get("applicable_channel") and not config.automatic.include_unscoped:
        return {"status": "not_enrolled", "reason": "unscoped_facts_not_enabled"}
    # The same bounded transaction the five-minute job would run. No direct
    # creation, no cursor shortcut, no LLM/review/dispatch. A backlog or hold
    # remains pending and is never falsely reported as enrolled.
    processor.tick()
    grant = current_grant(config, store)
    fact = current_fact()
    if not fact:
        return {"status": "rejected", "reason": "schedule_unavailable_or_stale"}
    if not grant:
        return {"status": "not_enrolled", "reason": "automatic_enrollment_not_authorized"}
    result = receipt(fact, grant)
    if result:
        return result
    row = matching_row(fact, grant)
    if row and store.has_pending_restore_divergence(row["id"], ctx=ctx):
        return {"status": "not_enrolled", "reason": "restore_divergence_hold"}
    if row and int(row["sends_count"] or 0) >= int(row["max_sends"] or 0):
        return {"status": "not_enrolled", "reason": "max_sends_reached"}
    return {"status": "awaiting_reconciliation", "fact_id": fid, "revision": rev}


def run_tool(operation, args, config, ctx, store, runner, *, policy_loader=None):
    if operation == "confirm_schedule":
        return confirm_schedule(args, config, ctx, store, runner, policy_loader=policy_loader)
    try:
        schedule = {
            key: normalize_utc_iso(args[key], tz_name="Europe/Athens") if key in args else None
            for key in ("next_eval_at", "deadline")
        }
    except TimezoneDatabaseUnavailableError:
        return {"status": "utc_offset_required"}
    except ValueError:
        return {"status": "invalid_schedule"}
    if operation == "create":
        if automatic_creation_authorized(config, store) and args.get("manual_override") is not True:
            return {"status": "rejected", "reason": "automatic_creation_active"}
        try:
            storage_zone = validate_timezone("Europe/Athens")
        except TimezoneDatabaseUnavailableError:
            storage_zone = "UTC"
        condition = dict(args.get("condition", {}))
        result = store.create_followup(
            ctx=ctx, fact_id=args["fact_id"], title=args["title"], trigger_kind=args["trigger_kind"],
            next_eval_at=schedule["next_eval_at"], deadline=schedule["deadline"],
            condition=condition, delivery_channel=config.channel, timezone_name=storage_zone,
            dependency_followup_id=args.get("dependency_followup_id"),
            dependency_fact_id=args.get("dependency_fact_id"), actor=PROFILE_OWNER,
        )
        response = safe_result(result)
        if result.get("status") == "created":
            response["scheduled_review"] = False
        return response
    fid = args.get("id")
    if operation == "view" and fid is None:
        return {"followups": [
            visible_item(row, runner, ctx)
            for row in store.list_followups(ctx=ctx, statuses=sorted(OPEN_STATUSES), limit=20)
        ]}
    row = store.get_followup(fid, ctx=ctx)
    if row is None:
        return {"status": "not_found"}
    if operation == "view":
        return {"followup": visible_item(row, runner, ctx)}
    if row["status"] in {"uncertain_sent", "needs_rebind_review"} or store.has_pending_restore_divergence(fid, ctx=ctx):
        return {"status": "manual_review_required"}
    new_status = {"resolve": "completed", "cancel": "cancelled"}.get(operation, row["status"])
    return safe_result(store.transition_status(
        fid, new_status, ctx=ctx, actor=PROFILE_OWNER, expected_state_version=row["state_version"],
        respect_active_lease=True, next_eval_at_utc=schedule["next_eval_at"],
        deadline_utc=schedule["deadline"], clear_deadline=args.get("clear_deadline", False),
        record_event_if_same_status=True, event_type="OWNER_SCHEDULE_CHANGED" if operation == "update" else None,
    ))


def run_command(raw_args, config, ctx, store, reconciler, runner):
    args = raw_args.split()
    if args in (["live", "on"], ["live", "off"], ["live", "continuous"]):
        return config.set_live(store, ctx, enabled=args[1] != "off", continuous=args[1] == "continuous")
    if args == ["live", "status"]:
        return {**config.live_status(store),
                "live_delivery_enabled": config.live_delivery_enabled,
                "continuous_delivery_enabled": config.continuous_delivery_enabled,
                "show_notification_details": config.show_notification_details,
                "show_notification_questions": config.show_notification_questions}
    if len(args) == 2 and args[0] in {"mute", "unmute"} and args[1] in CATEGORIES:
        return {"muted_categories": sorted(store.set_category_mute(
            ctx.profile_id, ctx.owner_user_id, args[1], muted=args[0] == "mute",
        ))}
    candidates = CandidateProcessor(config, ctx, store, runner.astakos_client, gate_policy=runner.gate.policy)
    if args in (["auto"], ["auto", "status"]):
        return candidates.diagnostics()
    if args == ["auto", "off"]:
        return candidates.set_policy(0)
    if args == ["auto", "proposals"]:
        return candidates.proposals()
    if len(args) == 3 and args[:2] == ["auto", "dismiss"]:
        return candidates.dismiss(args[2])
    if len(args) == 3 and args[:2] == ["auto", "enable"] and args[2] in LEVELS:
        return candidates.set_policy(LEVELS[args[2]])
    if not args or args == ["status"] or args == ["diagnostics"]:
        scoped = replace(ctx, scheduled_review_only=True)
        queue = ReviewQueue(config, scoped, store, reconciler, runner)
        digest = queue.digest()
        digest.update(mode="live" if config.live_grant(store) else "shadow",
                      cron_enabled=config.cron_enabled, schema=store.get_schema_version())
        if args == ["diagnostics"]:
            digest["automatic"] = candidates.diagnostics()
            digest["db_check"] = store.quick_check()
        # The local digest is intentionally richer than the slash-command output. Never expose the
        # autonomous timestamp or preview externally through a normal status request.
        digest.pop("authorized_followups")
        digest.pop("rendered_preview")
        digest["autonomous_snapshot"].pop("last_send_ts")
        return digest
    if args and args[0] == "preview" and len(args) in {1, 2}:
        queue = ReviewQueue(config, replace(ctx, scheduled_review_only=True), store, reconciler, runner)
        if len(args) == 1:
            preview = queue.digest()["rendered_preview"]
        else:
            preview = (None if queue.pending_legacy_dispatch()
                       else queue.shadow(queue.clock(), ids=[args[1]]).rendered_message)
        return {"preview": preview, "mode": "shadow"}
    if len(args) >= 2 and ID.fullmatch(args[1]) and not contains_secret(args[1]):
        command, fid, *options = args
        if command in {"cancel", "resolve"} and not options:
            return run_tool(command, {"id": fid}, config, ctx, store, runner)
        if command == "update" and len(options) == 1:
            return run_tool(command, {"id": fid, "next_eval_at": options[0]}, config, ctx, store, runner)
        row = store.get_followup(fid, ctx=ctx)
        if row is None:
            return {"status": "not_found"}
        if command in {"enroll", "unenroll"} and not options:
            enabled = command == "enroll"
            if row["delivery_channel"] != config.channel or (
                enabled and "bound_fact_id" not in visible_item(row, runner, ctx)
            ):
                return {"status": "binding_unavailable"}
            return safe_result(store.transition_status(
                fid, row["status"], ctx=ctx, actor=PROFILE_OWNER,
                expected_state_version=row["state_version"], respect_active_lease=True,
                scheduled_review=enabled, event_type="REVIEW_ENROLLED" if enabled else "REVIEW_UNENROLLED",
            ))
        if command == "rebind" and not options:
            candidates = [
                link["fact_id"] for link in store.get_fact_links(fid, ctx=ctx)
                if link["role"] == "split_candidate" and not contains_secret(link["fact_id"])
                and runner.astakos_client.get_authorized_fact(
                    link["fact_id"], ctx, delivery_channel=config.channel,
                ) is not None
            ]
            return {"candidates": sorted(candidates)[:20]}
        if command == "rebind" and len(options) == 1 and ID.fullmatch(options[0]):
            return safe_result(reconciler.resolve_rebind_review(fid, options[0], ctx=ctx))
        if command == "restore" and options in (["reverify"], ["cancel"]):
            return safe_result(reconciler.resolve_restore_divergence(fid, ctx=ctx, resolution=options[0]))
        if command == "restore" and len(options) == 2 and options[0] == "rebind" and ID.fullmatch(options[1]):
            return safe_result(reconciler.resolve_restore_divergence(
                fid, ctx=ctx, resolution="rebind", target_fact_id=options[1],
            ))
        if command == "uncertain" and options == ["cancel"]:
            return safe_result(store.resolve_uncertain_delivery(fid, ctx=ctx, resolution="cancel"))
        if command == "uncertain" and options == ["close"]:
            if row["status"] != "uncertain_sent":
                return {"status": "followup_not_uncertain"}
            return safe_result(store.transition_status(
                fid, "completed", ctx=ctx, actor=PROFILE_OWNER,
                expected_state_version=row["state_version"], respect_active_lease=True,
                event_type="UNCERTAIN_CLOSED_IN_SHADOW",
            ))
    return {"usage": "/bridge auto [status|off|enable detect|enable create|enable enroll] · /bridge live on|continuous|off|status · mute|unmute CATEGORY · cancel|resolve ID · update ID ISO_TIME · "
                     "/bridge [status|diagnostics|preview [ID]] · enroll ID · unenroll ID · rebind ID [FACT] · "
                     "restore ID (reverify|cancel|rebind FACT) · uncertain ID (cancel|close)"}


def _desktop_turn_message_id():
    """Return the attested turn message ID for a local/desktop DM turn, or ''."""
    try:
        from gateway.session_context import bound_session_env
        msg_id = bound_session_env("HERMES_SESSION_MESSAGE_ID")
        plat = bound_session_env("HERMES_SESSION_PLATFORM")
        if plat not in {"local", "desktop"}:
            return ""
        try:
            from gateway.session_context import _SESSION_TURN_EVENT
            from gateway.platforms.event import MessageEvent
            event = _SESSION_TURN_EVENT.get()
        except ImportError:
            return msg_id
        if event is None:
            return msg_id
        chat_id = bound_session_env("HERMES_SESSION_CHAT_ID")
        user_id = bound_session_env("HERMES_SESSION_USER_ID")
        actor_id = bound_session_env("HERMES_SESSION_ACTOR_ID")
        src = event.source
        if (not isinstance(event, MessageEvent)
                or getattr(event, "internal", False)
                or getattr(src, "is_bot", False)
                or getattr(src.platform, "value", "") != plat
                or src.chat_type not in {"dm", "private"}
                or not chat_id or str(src.chat_id) != chat_id
                or not user_id or str(src.user_id) != user_id or actor_id != user_id
                or not str(event.message_id or "").strip()):
            return ""
        if msg_id and str(event.message_id or "") != msg_id:
            return ""
        return msg_id or str(event.message_id or "")
    except Exception:
        return ""


def _agent_write_allowed(access):
    """Use the active Memory plugin's turn verdict; missing policy is a denial."""
    try:
        from gateway.session_context import bound_session_env
        from plugins.memory import import_provider_module

        msg_id = (_desktop_turn_message_id() if access.verified_channel == "desktop"
                  else bound_session_env("HERMES_SESSION_MESSAGE_ID"))
        if not msg_id:
            return False
        policy = import_provider_module("astakos-memory", "batch_confirmation")
        return policy.ordinary_write_allowed(
            access.profile_id, access.gateway_session_key, access.owner_user_id) is True
    except Exception:
        return False


def _schedule_commit_allowed(access, args):
    try:
        from plugins.memory import import_provider_module

        policy = import_provider_module("astakos-memory", "batch_confirmation")
        return policy.current_schedule_commit(
            access.profile_id, access.gateway_session_key, access.owner_user_id,
            args["fact_id"], args["expected_revision"]) is True
    except Exception:
        return False


def register(ctx):
    """Register via the real Hermes PluginContext, with lazy per-call profile resources."""
    from gateway.session_context import bound_session_env
    from hermes_constants import get_hermes_home

    home = get_hermes_home().resolve()
    unloaded = threading.Event()
    ctx.on_unload(unloaded.set)

    def invoke(action, source=None, key=""):
        if unloaded.is_set() or get_hermes_home().resolve() != home:
            return canonical({"status": "inactive"})
        try:
            config = Companion.load(home, ctx.get_config)
            if bound_session_env("HERMES_CRON_SESSION"):
                raise PermissionError("unauthorized")
            if source is None:
                def bound(name):
                    return bound_session_env("HERMES_SESSION_" + name)
                if bound("ACTOR_ID") != bound("USER_ID"):
                    raise PermissionError("unauthorized")
                turn_source = None
                if bound("PLATFORM") in {"local", "desktop"}:
                    try:
                        from gateway.session_context import _SESSION_TURN_EVENT
                        event = _SESSION_TURN_EVENT.get()
                        if event is not None and getattr(getattr(event, "source", None), "is_bot", False):
                            raise PermissionError("unauthorized")
                    except ImportError:
                        pass
                if bound("PLATFORM") == "whatsapp":
                    try:
                        from gateway.session_context import _SESSION_TURN_EVENT
                        from gateway.platforms.event import MessageEvent
                        event = _SESSION_TURN_EVENT.get()
                        if (isinstance(event, MessageEvent) and bound("MESSAGE_ID")
                                and str(event.message_id or "") == bound("MESSAGE_ID")):
                            turn_source = event.source
                    except ImportError:
                        pass
                access = config.interactive_context(
                    bound("PLATFORM"), bound("CHAT_TYPE"), bound("USER_ID"), bound("KEY"), bound("CHAT_ID"),
                    source=turn_source,
                )
            else:
                if getattr(source, "is_bot", False):
                    raise PermissionError("unauthorized")
                access = config.interactive_context(
                    getattr(getattr(source, "platform", None), "value", ""),
                    getattr(source, "chat_type", ""), getattr(source, "user_id", ""),
                    key, getattr(source, "chat_id", ""), source=source, allow_desktop=False,
                )
            with config.open() as (store, reconciler, runner):
                return canonical(action(config, access, store, reconciler, runner))
        except PermissionError:
            return canonical({"status": "unauthorized"})
        except SetupNeeded:
            return canonical({"status": "setup_needed"})
        except Exception:
            return canonical({"status": "unavailable"})

    def handler_for(operation):
        def handler(args, **_runtime):
            try:
                validate_args(operation, args)
            except (ValueError, TypeError, RecursionError):
                return canonical({"status": "invalid_arguments"})
            def authorized_tool(config, access, store, _reconciler, runner):
                if operation != "view" and not _agent_write_allowed(access):
                    return {"status": "rejected", "reason": "ordinary_turn_write_not_authorized"}
                if operation == "confirm_schedule" and not _schedule_commit_allowed(access, args):
                    return {"status": "rejected", "reason": "same_turn_schedule_commit_required"}
                return run_tool(operation, args, config, access, store, runner,
                                policy_loader=lambda: Companion.load(home, ctx.get_config))

            return invoke(authorized_tool)
        return handler

    def command(raw_args, *, source=None, session_key=""):
        if source is None:
            return canonical({"status": "unauthorized"})
        return invoke(lambda *resources: run_command(raw_args, *resources), source, session_key)

    for operation, (description, required, optional) in TOOLS.items():
        name = f"bridge_{operation}"
        schema = {
            "name": name, "description": description,
            "parameters": {
                "type": "object", "additionalProperties": False, "required": list(required),
                "properties": {key: FIELDS[key] for key in required + optional},
            },
        }
        ctx.register_tool(name, PLUGIN_ID, schema, handler_for(operation),
                          default_platforms=(*CHANNELS, "cli", "local", "desktop"))
    ctx.register_command("bridge", command, description="Manage Astakos follow-ups and live delivery", args_hint="[action]")
