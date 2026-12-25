"""Entrypoint: validate configuration, start the mirror thread and the HTTP server."""

from __future__ import annotations

import logging
import os
import sys

from .config import ConfigError, load_config
from .k8s import KubeClient
from .mirror import Mirror
from .vault import OciVaultClient
from .web import App, make_server


def main() -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    log = logging.getLogger("oci_secrets")
    try:
        config = load_config(os.environ)
    except ConfigError as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2

    vault = OciVaultClient.from_config(config)
    kube = None
    if config.k8s_mirror_namespace or config.k8s_sync_targets:
        kube = KubeClient(
            api_url=config.k8s_api_url,
            token_file=config.k8s_token_file,
            ca_file=config.k8s_ca_file,
            timeout_seconds=config.k8s_timeout_seconds,
        )
    mirror = Mirror(
        vault,
        kube,
        mirror_namespace=config.k8s_mirror_namespace,
        targets=config.k8s_sync_targets,
    )
    app = App(config, vault, mirror)
    mirror.start_background(config.k8s_sync_interval_seconds)
    server = make_server(config.bind_address, config.port, app)
    log.info(
        "listening on %s:%s region=%s mirror=%s",
        config.bind_address,
        config.port,
        config.oci_region,
        "on" if mirror.enabled else "off",
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        mirror.stop_background()
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
