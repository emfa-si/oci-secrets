"""Mirror OCI Vault secrets into Kubernetes Secrets in k3s."""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from .config import SyncTarget
from .k8s import (
    MANAGED_LABEL,
    MANAGED_VALUE,
    ROTATED_ANNOTATION,
    SOURCE_ANNOTATION,
    KubeClient,
    KubeConflict,
    KubeError,
)
from .vault import SecretInfo, VaultClient, VaultError

log = logging.getLogger("oci_secrets.mirror")


@dataclass(frozen=True)
class MirrorStatus:
    secret: str
    target: str
    state: str  # ok | conflict | error
    detail: str
    at: str


class Mirror:
    def __init__(
        self,
        vault: VaultClient,
        kube: Optional[KubeClient],
        *,
        mirror_namespace: Optional[str] = None,
        targets: Optional[List[SyncTarget]] = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.vault = vault
        self.kube = kube
        self.mirror_namespace = mirror_namespace
        self.targets = list(targets or [])
        self._clock = clock
        self._statuses: Dict[str, List[MirrorStatus]] = {}
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    @property
    def enabled(self) -> bool:
        return bool(self.mirror_namespace or self.targets)

    def _now_iso(self) -> str:
        return datetime.fromtimestamp(self._clock(), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    def _today(self) -> str:
        return datetime.fromtimestamp(self._clock(), tz=timezone.utc).date().isoformat()

    def _target_label(self, target: SyncTarget) -> str:
        return f"{target.namespace}/{target.name}[{target.key}]"

    def targets_for(self, secret_name: str) -> List[SyncTarget]:
        merged: Dict[Tuple[str, str, str], SyncTarget] = {}
        if self.mirror_namespace:
            implicit = SyncTarget(
                secret=secret_name,
                namespace=self.mirror_namespace,
                name=secret_name,
                key="value",
            )
            merged[(implicit.namespace, implicit.name, implicit.key)] = implicit
        for target in self.targets:
            if target.secret != secret_name:
                continue
            key = (target.namespace, target.name, target.key)
            if key in merged:
                labels = dict(merged[key].labels)
                labels.update(target.labels)
                merged[key] = SyncTarget(
                    secret=secret_name,
                    namespace=target.namespace,
                    name=target.name,
                    key=target.key,
                    labels=labels,
                )
            else:
                merged[key] = target
        return list(merged.values())

    def _store_statuses(self, secret_name: str, statuses: List[MirrorStatus]) -> None:
        with self._lock:
            self._statuses[secret_name] = statuses

    def status_for(self, secret_name: str) -> List[MirrorStatus]:
        with self._lock:
            return list(self._statuses.get(secret_name, []))

    def all_statuses(self) -> Dict[str, List[MirrorStatus]]:
        with self._lock:
            return {key: list(value) for key, value in self._statuses.items()}

    def _apply(self, info: SecretInfo, data: bytes, target: SyncTarget, version: int) -> MirrorStatus:
        at = self._now_iso()
        label = self._target_label(target)
        if self.kube is None:
            return MirrorStatus(info.name, label, "error", "NoKubernetesClient", at)
        labels = dict(target.labels)
        labels[MANAGED_LABEL] = MANAGED_VALUE
        annotations = {
            SOURCE_ANNOTATION: info.name,
            ROTATED_ANNOTATION: self._today(),
        }
        try:
            self.kube.upsert_secret(
                target.namespace,
                target.name,
                {target.key: data},
                labels,
                annotations,
            )
        except KubeConflict as exc:
            log.warning("mirror %s -> %s conflict %s", info.name, label, exc.code)
            return MirrorStatus(info.name, label, "conflict", exc.code, at)
        except KubeError as exc:
            log.warning("mirror %s -> %s error %s", info.name, label, exc.code)
            return MirrorStatus(info.name, label, "error", exc.code, at)
        except Exception as exc:  # noqa: BLE001 - surfaced, never fatal
            log.warning("mirror %s -> %s failed %s", info.name, label, type(exc).__name__)
            return MirrorStatus(info.name, label, "error", type(exc).__name__, at)
        log.info("mirror %s -> %s version %d ok", info.name, label, version)
        return MirrorStatus(info.name, label, "ok", f"version {version}", at)

    def _apply_all(self, info: Optional[SecretInfo], name: str, targets: List[SyncTarget]) -> List[MirrorStatus]:
        at = self._now_iso()
        if not targets:
            return []
        if info is None:
            statuses = [
                MirrorStatus(name, self._target_label(target), "error", "SecretNotFound", at)
                for target in targets
            ]
            self._store_statuses(name, statuses)
            return statuses
        try:
            data, version = self.vault.get_value(info.id, None)
        except VaultError as exc:
            statuses = [
                MirrorStatus(name, self._target_label(target), "error", exc.code, at)
                for target in targets
            ]
            self._store_statuses(name, statuses)
            return statuses
        statuses = [self._apply(info, data, target, version) for target in targets]
        self._store_statuses(name, statuses)
        return statuses

    def delete_secret(self, name: str) -> List[MirrorStatus]:
        """Remove managed Kubernetes copies after the vault secret is deleted."""
        if not self.enabled:
            return []
        targets = self.targets_for(name)
        if not targets:
            return []
        at = self._now_iso()
        statuses: List[MirrorStatus] = []
        for target in targets:
            label = self._target_label(target)
            if self.kube is None:
                statuses.append(MirrorStatus(name, label, "error", "NoKubernetesClient", at))
                continue
            try:
                removed = self.kube.delete_secret(target.namespace, target.name)
                statuses.append(
                    MirrorStatus(name, label, "ok", "deleted" if removed else "absent", at)
                )
            except KubeConflict as exc:
                log.warning("mirror delete %s -> %s conflict %s", name, label, exc.code)
                statuses.append(MirrorStatus(name, label, "conflict", exc.code, at))
            except KubeError as exc:
                log.warning("mirror delete %s -> %s error %s", name, label, exc.code)
                statuses.append(MirrorStatus(name, label, "error", exc.code, at))
            except Exception as exc:  # noqa: BLE001
                log.warning("mirror delete %s -> %s failed %s", name, label, type(exc).__name__)
                statuses.append(MirrorStatus(name, label, "error", type(exc).__name__, at))
        self._store_statuses(name, statuses)
        return statuses

    def sync_secret(self, name: str) -> List[MirrorStatus]:
        if not self.enabled:
            return []
        targets = self.targets_for(name)
        if not targets:
            return []
        try:
            info = self.vault.get_secret(name)
        except VaultError as exc:
            at = self._now_iso()
            statuses = [
                MirrorStatus(name, self._target_label(target), "error", exc.code, at)
                for target in targets
            ]
            self._store_statuses(name, statuses)
            return statuses
        return self._apply_all(info, name, targets)

    def reconcile_once(self) -> List[MirrorStatus]:
        if not self.enabled:
            return []
        names: List[str] = []
        infos: Dict[str, Optional[SecretInfo]] = {}
        if self.mirror_namespace:
            try:
                listed = self.vault.list_secrets()
            except VaultError as exc:
                log.warning("mirror reconcile list failed %s", exc.code)
                return []
            for info in listed:
                names.append(info.name)
                infos[info.name] = info
        for target in self.targets:
            if target.secret not in names:
                names.append(target.secret)
                try:
                    infos[target.secret] = self.vault.get_secret(target.secret)
                except VaultError:
                    infos[target.secret] = None
        all_statuses: List[MirrorStatus] = []
        for name in names:
            targets = self.targets_for(name)
            if not targets:
                continue
            all_statuses.extend(self._apply_all(infos.get(name), name, targets))
        return all_statuses

    def start_background(self, interval_seconds: int) -> None:
        if not self.enabled:
            return
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def loop() -> None:
            while True:
                try:
                    self.reconcile_once()
                except Exception as exc:  # noqa: BLE001 - keep the reconciler alive
                    log.warning("mirror reconcile failed %s", type(exc).__name__)
                if self._stop.wait(interval_seconds):
                    break

        self._thread = threading.Thread(target=loop, name="secrets-mirror", daemon=True)
        self._thread.start()

    def stop_background(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
