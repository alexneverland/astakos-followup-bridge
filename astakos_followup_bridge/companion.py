"""Profile-scoped resources and authorization for the Hermes companion."""

from contextlib import contextmanager
from dataclasses import dataclass, field, replace
import hashlib
from pathlib import Path
from typing import Any, Optional
from uuid import uuid4

from .authz_bridge import (
    AstakosReadOnlyClient, BridgeAccessContext, OwnerLinkPolicy, canonical_profile_id,
    load_owner_links, resolve_verified_channel,
)
from .bridge_store import BridgeStore, TimezoneDatabaseUnavailableError
from .delivery import DeliveryRunner, RecipientAuthorizer
from .candidates import AutomaticPolicy
from .gate import AutonomousCoexistenceReader, SendGate, SendGatePolicy
from .reconciler import LifecycleCleanupPolicy, Reconciler
from .renderer import DATE_FORMATS, NotificationRenderer, normalize_notification_locale
from .secrets import contains_secret

PLUGIN_ID = "astakos-followup-bridge"
CHANNELS = ("telegram", "whatsapp")


class SetupNeeded(ValueError):
    """The profile has no valid Bridge configuration."""


@dataclass(frozen=True)
class Companion:
    home: Path
    owner: str
    channel: str
    recipient: str
    language: str
    cron_enabled: bool
    automatic: AutomaticPolicy = field(default_factory=AutomaticPolicy)
    gate_policy: SendGatePolicy = field(default_factory=SendGatePolicy)
    live_delivery_enabled: bool = False
    continuous_delivery_enabled: bool = False
    show_notification_details: bool = False
    show_notification_questions: bool = False
    lifecycle_cleanup: LifecycleCleanupPolicy = field(default_factory=LifecycleCleanupPolicy)
    date_format: Optional[str] = None
    automatic_post_event_outcome_checkin: bool = False
    automatic_adaptive_outcome_checkin: bool = False

    @classmethod
    def load(cls, home: Path, read_setting) -> "Companion":
        owner = read_setting("owner_id", "")
        channel = read_setting("channel", "")
        recipient = read_setting("recipient", "")
        try:
            language = normalize_notification_locale(read_setting("language", "el"))
        except ValueError as exc:
            raise SetupNeeded("invalid_language") from exc
        date_format = read_setting("date_format", None)
        if date_format is not None and (not isinstance(date_format, str) or date_format not in DATE_FORMATS):
            raise SetupNeeded("invalid_date_format")
        cron_enabled = read_setting("cron_enabled", False)
        live = read_setting("live_delivery_enabled", False)
        continuous = read_setting("continuous_delivery_enabled", False)
        details = read_setting("show_notification_details", False)
        questions = read_setting("show_notification_questions", False)
        post_event_checkin = read_setting("automatic_post_event_outcome_checkin", False)
        adaptive_checkin = read_setting("automatic_adaptive_outcome_checkin", False)
        if (
            read_setting("shadow_mode", True) is not True
            or type(live) is not bool
            or type(continuous) is not bool
            or type(details) is not bool
            or type(questions) is not bool
            or type(post_event_checkin) is not bool
            or type(adaptive_checkin) is not bool
            or (questions and not details)
            or (details and channel != "telegram")
            or ((live or continuous) and channel != "telegram")
            or type(cron_enabled) is not bool
            or not all(isinstance(value, str) and value and value == value.strip()
                       and len(value) <= 160 and not contains_secret(value)
                       for value in (owner, channel, recipient, language))
            or channel not in CHANNELS
        ):
            raise SetupNeeded("setup_needed")
        try:
            automatic = AutomaticPolicy.load(read_setting)
        except ValueError as exc:
            raise SetupNeeded("invalid_automatic_policy") from exc
        try:
            gate_policy = SendGatePolicy(
                timezone=read_setting("timezone", "Europe/Athens"),
                quiet_start_hour=read_setting("quiet_start_hour", 23),
                quiet_end_hour=read_setting("quiet_end_hour", 8),
                cooldown_minutes=read_setting("cooldown_minutes", 90),
                respect_autonomous_cooldown=False,
            )
        except TimezoneDatabaseUnavailableError as exc:
            raise SetupNeeded("timezone_data_unavailable") from exc
        except (ValueError, TypeError) as exc:
            raise SetupNeeded("invalid_gate_policy") from exc
        try:
            lifecycle_cleanup = LifecycleCleanupPolicy(
                enabled=read_setting("lifecycle_cleanup_enabled", True),
                temporary_inactivity_days=read_setting("temporary_inactivity_days", 7),
                commitment_inactivity_days=read_setting("commitment_inactivity_days", 30),
            )
        except (ValueError, TypeError) as exc:
            raise SetupNeeded("invalid_lifecycle_policy") from exc
        config = cls(
            Path(home).resolve(), owner, channel, recipient, language, cron_enabled, automatic,
            gate_policy, live, continuous, details, questions, lifecycle_cleanup, date_format,
            post_event_checkin, adaptive_checkin,
        )
        config.links()
        return config

    @property
    def profile_id(self) -> str:
        return canonical_profile_id(self.home)

    def path(self, *parts: str) -> Path:
        result = self.home.joinpath(*parts)
        if result.resolve() != result:
            raise SetupNeeded("unsafe_profile_path")
        return result

    def links(self) -> OwnerLinkPolicy:
        links = load_owner_links(self.path("astakos_memory", "owner-links.json"))
        if links.links.get(self.channel, {}).get(self.recipient) != self.owner:
            raise SetupNeeded("setup_needed")
        self.recipient_authorizer(links)
        return links

    def recipient_authorizer(self, links: OwnerLinkPolicy) -> RecipientAuthorizer:
        return RecipientAuthorizer(
            {(self.owner, self.channel): f"{self.channel}:{self.recipient}"}, owner_links=links,
        )

    def interactive_context(
        self, platform: str, chat_type: str, actor: str, key: str, chat_id: str, *, source=None,
        allow_desktop: bool = True,
    ) -> BridgeAccessContext:
        # Desktop is an owner control surface, never a delivery transport.
        # Verify the actual local DM route and explicit owner link; retain the
        # real desktop channel for all Memory/Bridge visibility checks.
        if allow_desktop and platform in {"local", "desktop"}:
            if (chat_type != "dm" or not actor or not chat_id or not key
                    or resolve_verified_channel("desktop", key) != "desktop"
                    or (platform == "local" and key.split(":", 4)[2] != "local")
                    or key.split(":", 4)[4] != chat_id):
                raise PermissionError("unauthorized")
            owner = self.links().resolve_owner("desktop", actor, gateway_session_key=key)
            if owner != self.owner:
                raise PermissionError("unauthorized")
            return BridgeAccessContext(self.profile_id, owner, "desktop", "desktop", key, True)
        if (
            platform != self.channel or chat_type != "dm" or actor != self.recipient
            or chat_id != actor or not key or resolve_verified_channel(platform, key) != platform
        ):
            raise PermissionError("unauthorized")
        route_chat = key.split(":", 4)[4]
        if platform == "whatsapp" and not (actor.isascii() and actor.isdigit() and route_chat == actor):
            try:
                from gateway.session import SessionSource
                from gateway.session_identity import receiving_bridge_home
                from gateway.whatsapp_identity import canonical_whatsapp_identifier
                if (not isinstance(source, SessionSource) or source.is_bot
                        or getattr(source.platform, "value", "") != platform or source.chat_type != "dm"
                        or str(source.chat_id) != chat_id or str(source.user_id) != actor
                        or route_chat != canonical_whatsapp_identifier(chat_id, receiving_bridge_home(source))):
                    raise PermissionError("unauthorized")
            except ImportError as exc:
                raise PermissionError("unauthorized") from exc
        elif route_chat != chat_id:
            raise PermissionError("unauthorized")
        owner = self.links().resolve_owner(platform, actor, gateway_session_key=key)
        if owner != self.owner:
            raise PermissionError("unauthorized")
        return BridgeAccessContext(self.profile_id, owner, platform, platform, key, True)

    def cron_context(self) -> BridgeAccessContext:
        if not self.cron_enabled:
            raise SetupNeeded("cron_disabled")
        self.links()
        return BridgeAccessContext(
            self.profile_id, self.owner, self.channel, self.channel, scheduled_review_only=True,
        )

    def _live_key(self) -> str:
        identity = (self.profile_id, self.owner, self.channel)
        return "m6_live:" + hashlib.sha256(repr(identity).encode()).hexdigest()

    def _live_policy(self) -> str:
        policy = (self.recipient, self.language, self.gate_policy, self.automatic)
        # Keep legacy pilot grants compatible, but enabling continuous mode
        # changes the consent fingerprint and requires explicit owner activation.
        if self.continuous_delivery_enabled:
            policy += ("continuous-ceiling-v1",)
        if self.show_notification_details:
            policy += ("notification-details-opt-in-v1",)
        if self.show_notification_questions:
            policy += ("notification-questions-opt-in-v1",)
        if self.date_format is not None:
            policy += (("date-format", self.date_format),)
        if self.automatic_post_event_outcome_checkin:
            policy += ("post-event-outcome-checkin-v1",)
        if self.automatic_adaptive_outcome_checkin:
            policy += ("adaptive-outcome-checkin-v1",)
        return hashlib.sha256(repr(policy).encode()).hexdigest()

    def _live_permit(self, store: BridgeStore) -> str:
        if not (self.live_delivery_enabled and self.cron_enabled and self.channel == "telegram"):
            return ""
        value = store.get_kv(self._live_key()) or ""
        fields = value.split(":")
        modes = {"0", "1", "continuous"} if self.continuous_delivery_enabled else {"0", "1"}
        if len(fields) == 3 and fields[0] == self._live_policy() and fields[2] in modes:
            return value
        return ""

    def live_grant(self, store: BridgeStore) -> str:
        permit = self._live_permit(store)
        return permit if permit.endswith((":1", ":continuous")) else ""

    def authorize_dispatch(self, store: BridgeStore, grant: str, *, checkpoint: tuple[str, str]) -> bool:
        """Fence every final dispatch against the current consent and review generation."""
        if not grant or self.live_grant(store) != grant:
            return False
        if grant.endswith(":continuous"):
            # Rotate the nonce, not the standing authorization. An old review
            # cannot reuse its grant even if its checkpoint has not settled.
            replacement = self._live_policy() + ":" + uuid4().hex + ":continuous"
        else:
            replacement = grant[:-1] + "0"
        return store.compare_and_set_kv(
            self._live_key(), grant, replacement, expected_checkpoint=checkpoint,
        )

    def live_status(self, store: BridgeStore) -> dict:
        permit = self._live_permit(store)
        continuous = permit.endswith(":continuous")
        remaining = None if continuous else int(permit.endswith(":1"))
        return {"mode": "live" if continuous or remaining else "shadow",
                "continuous": continuous, "pilot_remaining_dms": remaining,
                "pilot_exhausted": permit.endswith(":0")}

    def set_live(self, store: BridgeStore, ctx: BridgeAccessContext, *, enabled: bool, continuous: bool = False) -> dict:
        expected = self.interactive_context("telegram", "dm", self.recipient, ctx.gateway_session_key, self.recipient)
        if ctx != expected:
            raise PermissionError("unauthorized")
        if enabled and not (self.live_delivery_enabled and self.cron_enabled):
            return {"status": "live_ceiling_disabled"}
        if enabled and continuous and not self.continuous_delivery_enabled:
            return {"status": "continuous_ceiling_disabled"}
        old = store.get_kv(self._live_key())
        if not enabled:
            store.set_kv(self._live_key(), "off")
            return {"status": "shadow"}
        permit = self._live_permit(store)
        if permit.endswith(":continuous"):
            return {"status": "live", "continuous": True}
        if permit and not continuous:
            return {"status": "live" if permit.endswith(":1") else "pilot_exhausted"}
        mode = "continuous" if continuous else "1"
        token = self._live_policy() + ":" + uuid4().hex + ":" + mode
        if not store.compare_and_set_kv(self._live_key(), old, token):
            return {"status": "retry"}
        return {"status": "live", "continuous": True} if continuous else {"status": "live"}

    @contextmanager
    def open(self):
        links = self.links()
        memory_path = self.path("astakos_memory", "astakos_memory.db")
        bridge_path = self.path("plugin-data", PLUGIN_ID, "bridge.db")
        autonomous_path = self.path("plugin-data", "hermes-autonomous", "followups.db")
        with AstakosReadOnlyClient(memory_path) as memory:
            with BridgeStore(bridge_path, astakos_client=memory) as store:
                reader = AutonomousCoexistenceReader(autonomous_path)
                runner = DeliveryRunner(
                    store, memory, SendGate(store, policy=self.gate_policy, autonomous_reader=reader),
                    NotificationRenderer(default_language=self.language, prefix="Astakos · ",
                                         show_notification_details=self.show_notification_details,
                                         show_notification_questions=self.show_notification_questions,
                                         date_format=self.date_format), self.recipient_authorizer(links),
                    live_delivery_enabled=bool(self.live_grant(store)),
                )
                yield store, Reconciler(store, memory, cleanup_policy=self.lifecycle_cleanup), runner


def public_item(row: dict[str, Any]) -> dict[str, Any]:
    return {
        key: row[key]
        for key in ("id", "title", "trigger_kind", "status", "next_eval_at_utc", "deadline_utc",
                    "sends_count", "max_sends", "bound_fact_id", "bound_revision", "bound_slot_key")
        if key in row and not (isinstance(row[key], str) and contains_secret(row[key]))
    }
