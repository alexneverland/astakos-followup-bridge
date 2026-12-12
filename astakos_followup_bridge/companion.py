"""Profile-scoped resources and authorization for the Hermes companion."""

from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .authz_bridge import (
    AstakosReadOnlyClient, BridgeAccessContext, OwnerLinkPolicy, canonical_profile_id,
    load_owner_links, resolve_verified_channel,
)
from .bridge_store import BridgeStore, TimezoneDatabaseUnavailableError
from .delivery import DeliveryRunner, RecipientAuthorizer
from .candidates import AutomaticPolicy
from .gate import AutonomousCoexistenceReader, SendGate, SendGatePolicy
from .reconciler import Reconciler
from .renderer import NotificationRenderer
from .secrets import contains_secret

PLUGIN_ID = "astakos-followup-bridge"
CHANNELS = ("telegram", "whatsapp")


class SetupNeeded(ValueError):
    """The profile has no valid shadow configuration."""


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

    @classmethod
    def load(cls, home: Path, read_setting) -> "Companion":
        owner = read_setting("owner_id", "")
        channel = read_setting("channel", "")
        recipient = read_setting("recipient", "")
        language = read_setting("language", "el")
        cron_enabled = read_setting("cron_enabled", False)
        if (
            read_setting("shadow_mode", True) is not True
            or read_setting("live_delivery_enabled", False) is not False
            or type(cron_enabled) is not bool
            or not all(isinstance(value, str) and value and value == value.strip()
                       and len(value) <= 160 and not contains_secret(value)
                       for value in (owner, channel, recipient, language))
            or channel not in CHANNELS
            or language not in {"el", "en"}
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
            )
        except (ValueError, TypeError, TimezoneDatabaseUnavailableError) as exc:
            raise SetupNeeded("invalid_gate_policy") from exc
        config = cls(Path(home).resolve(), owner, channel, recipient, language, cron_enabled, automatic, gate_policy)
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
        self, platform: str, chat_type: str, actor: str, key: str, chat_id: str,
    ) -> BridgeAccessContext:
        if (
            platform != self.channel or chat_type != "dm" or actor != self.recipient
            or chat_id != actor or not key or resolve_verified_channel(platform, key) != platform
            or key.split(":")[4] != chat_id
        ):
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
                    NotificationRenderer(), self.recipient_authorizer(links),
                    live_delivery_enabled=False,
                )
                yield store, Reconciler(store, memory), runner


def public_item(row: dict[str, Any]) -> dict[str, Any]:
    return {
        key: row[key]
        for key in ("id", "title", "trigger_kind", "status", "next_eval_at_utc", "deadline_utc",
                    "sends_count", "max_sends", "bound_fact_id", "bound_revision", "bound_slot_key")
        if key in row and not (isinstance(row[key], str) and contains_secret(row[key]))
    }
