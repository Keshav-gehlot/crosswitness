"""python -m crosswitness_app [--host 127.0.0.1] [--port 8000]"""
import argparse
import logging
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m crosswitness_app")
    ap.add_argument("--host", default="127.0.0.1", help="0.0.0.0 to listen on the network (set CW_API_TOKEN then)")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--log-level", default="info")
    a = ap.parse_args(argv)
    import uvicorn
    from .api import create_app
    logging.basicConfig(level=a.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    app = create_app()
    s = app.state.settings
    print(f"CROSSWITNESS app on http://{a.host}:{a.port}  database={app.state.engine.dialect.name}  "
          f"data={s.data_dir}  auth={'token' if s.api_token else 'off (local only)'}", flush=True)
    if a.host not in ("127.0.0.1", "localhost") and not s.api_token:
        print("warning: listening beyond this computer without CW_API_TOKEN; anyone who can reach it can write",
              file=sys.stderr)
    uvicorn.run(app, host=a.host, port=a.port, log_level=a.log_level)
    return 0


if __name__ == "__main__":
    sys.exit(main())
