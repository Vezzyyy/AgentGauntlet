"""Launch Ollama + a public Cloudflare Quick Tunnel on Google Colab's free T4 GPU.

Usage inside a Google Colab (T4 GPU) cell:
    !git clone https://github.com/Vezzyyy/AgentGauntlet.git
    !python AgentGauntlet/scripts/colab_ollama_tunnel.py --model qwen2.5:7b

Copy the printed `https://*.trycloudflare.com` URL into AgentGauntlet's `OLLAMA_BASE_URL`
environment variable, Streamlit Secrets, or sidebar `Ollama URL` field.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

_TUNNEL_URL_RE = re.compile(r"https://[a-zA-Z0-9.-]+\.trycloudflare\.com")
_CLOUDFLARED_URL = (
    "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64"
)


def _run(cmd: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=check, text=True)


def _wait_for_ollama(timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as resp:
                if resp.status == 200:
                    return
        except OSError:
            time.sleep(0.5)
    raise RuntimeError("Ollama server did not become ready on port 11434.")


def main() -> None:
    parser = argparse.ArgumentParser(description="Start Ollama + trycloudflare tunnel on Colab T4.")
    parser.add_argument("--model", default="qwen2.5:7b", help="Ollama model tag to pull.")
    args = parser.parse_args()

    print("[1/4] Installing Ollama dependencies (pciutils, zstd) & Ollama...")
    _run(
        [
            "bash",
            "-lc",
            "apt-get update -qq && apt-get install -y -qq pciutils zstd >/dev/null",
        ]
    )
    _run(["bash", "-lc", "curl -fsSL https://ollama.com/install.sh | sh"])

    cf_bin = Path("/usr/local/bin/cloudflared")
    if not cf_bin.exists():
        print("[2/4] Downloading cloudflared...")
        _run(["curl", "-fsSL", _CLOUDFLARED_URL, "-o", str(cf_bin)])
        cf_bin.chmod(0o755)

    print("[3/4] Starting Ollama server and pulling model:", args.model)
    ollama_env = {
        **os.environ,
        "OLLAMA_HOST": "127.0.0.1:11434",
        "OLLAMA_ORIGINS": "*",
        "OLLAMA_FLASH_ATTENTION": "1",
        "OLLAMA_KEEP_ALIVE": "30m",
    }
    ollama_proc = subprocess.Popen(
        ["ollama", "serve"],
        env=ollama_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    _wait_for_ollama()
    _run(["ollama", "pull", args.model])
    print("[3/4] Warming model into GPU VRAM...")
    _run(["ollama", "run", args.model, "ok"])

    print("[4/4] Opening Cloudflare Quick Tunnel -> http://127.0.0.1:11434 ...")
    tunnel_proc = subprocess.Popen(
        [
            str(cf_bin),
            "tunnel",
            "--url",
            "http://127.0.0.1:11434",
            "--http-host-header",
            "localhost:11434",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    assert tunnel_proc.stdout is not None

    printed_url = False
    try:
        for line in tunnel_proc.stdout:
            match = _TUNNEL_URL_RE.search(line)
            if match and not printed_url:
                printed_url = True
                url = match.group(0)
                print("\n" + "=" * 64)
                print(f"PUBLIC OLLAMA URL: {url}")
                print("Paste this into AgentGauntlet's Streamlit sidebar 'Ollama URL'")
                print(f"or set: OLLAMA_BASE_URL={url}")
                print("=" * 64 + "\n")
                sys.stdout.flush()
    except KeyboardInterrupt:
        print("Shutting down tunnel and Ollama...")
    finally:
        tunnel_proc.terminate()
        ollama_proc.terminate()


if __name__ == "__main__":
    main()
