"""python -m crosswitness_app [--host 127.0.0.1] [--port 8000]"""
import argparse
import ipaddress
import logging
import os
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness_app")
    ap.add_argument("--host", default="127.0.0.1", help="0.0.0.0 to listen on the network (set CW_API_TOKEN then)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--log-level", default="info")
    a = ap.parse_args(argv)
    from .config import load_settings
    settings = load_settings()
    try:
        loopback = ipaddress.ip_address(a.host).is_loopback
    except ValueError:
        loopback = a.host.lower() == "localhost"
    # Compose publishes this container only on 127.0.0.1 by default. That
    # explicit mode lets the local Docker quickstart run without a token.
    local_container = os.environ.get("CW_LOCALHOST_PUBLISHED_CONTAINER") == "1"
    if not loopback and not settings.api_token and not local_container:
        ap.error("network access requires CW_API_TOKEN; keep the app behind HTTPS or a private network tunnel")
    import uvicorn
    from .api import create_app
    logging.basicConfig(level=a.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app()
    s = app.state.settings
    print(f"CROSSWITNESS app on http://{a.host}:{a.port}  database={app.state.engine.dialect.name}  "
          f"data={s.data_dir}  auth={'token' if s.api_token else 'off (local only)'}", flush=True)
    if not loopback:
        if local_container and not s.api_token:
            print("token is off; keep the host port bound to 127.0.0.1", file=sys.stderr, flush=True)
        else:
            print("network listener uses HTTP; use only on a trusted private network or secure it with HTTPS",
                  file=sys.stderr, flush=True)
    uvicorn.run(app, host=a.host, port=a.port, log_level=a.log_level)
    return 0


if __name__ == "__main__":
    sys.exit(main())
