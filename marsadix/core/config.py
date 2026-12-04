"""
Configuration.  Priority (lowest -> highest):
    built-in defaults  <  config.toml  <  environment variables / .env

Secrets (API keys, webhooks) go in .env ONLY, never in config.toml or git.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field, fields
from pathlib import Path
from typing import Optional

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # Python 3.10
    tomllib = None

from .textfile import read_text

log = logging.getLogger(__name__)


class ConfigError(ValueError):
    pass


SCAN_MODES = ("passive", "active")

# Scans used to have three modes. The two old active ones now mean "active".
LEGACY_MODES = {"standard": "active", "full": "active"}


def normalize_mode(value) -> str:
    """'standard' and 'full' (old names) -> 'active'. Anything else comes back lower-cased."""
    v = str(getattr(value, "value", value)).strip().lower()
    return LEGACY_MODES.get(v, v)

# environment variable -> Config field
ENV_MAP = {
    "MARSADIX_DB": "db_path",
    "MARSADIX_OUTPUT_DIR": "output_dir",
    # Recon tuning
    "MARSADIX_DNS_RATE_LIMIT": "dns_rate_limit",
    "MARSADIX_MAX_PERMUTATIONS": "max_permutations",
    "MARSADIX_MAX_CONCURRENT_TOOLS": "max_concurrent_tools",
    "MARSADIX_BRUTEFORCE_WORDLIST": "bruteforce_wordlist",
    "MARSADIX_RESOLVERS_FILE": "resolvers_file",
    # CVE sources
    "NVD_API_KEY": "nvd_api_key",
    # Recon data sources (R2)
    "VIRUSTOTAL_API_KEY": "virustotal_api_key",
    "OTX_API_KEY": "otx_api_key",
    "CHAOS_API_KEY": "chaos_api_key",
    # Alert channels (M12, M14, M18)
    "DISCORD_WEBHOOK_URL": "discord_webhook",
    # This is the env var *name*, not a secret value.
    "TELEGRAM_BOT_TOKEN": "telegram_bot_token",  # nosec B105
    "TELEGRAM_CHAT_ID": "telegram_chat_id",
    # When an alert is sent (M12): lower the confidence/priority bar, cap how many go out per run
    "MARSADIX_ALERT_MIN_CONFIDENCE": "alert_min_confidence",
    "MARSADIX_ALERT_MIN_PRIORITY": "alert_min_priority",
    "MARSADIX_ALERT_MAX_PER_RUN": "alert_max_per_run",
}


@dataclass
class Config:
    db_path: str = "marsadix.db"
    output_dir: str = "output"
    max_depth: int = 2            # recursion depth limit
    rate_limit: int = 50          # requests/second handed to the tools
    tool_timeout: int = 600       # hard upper bound (seconds) for ANY single external tool
    max_concurrent_tools: int = 8  # external tool processes allowed to run at the same time
    whatweb_threads: int = 0      # whatweb threads per process; 0 = one per req/s, max 40
    whatweb_chunk: int = 120      # URLs handed to one whatweb process
    parallel_stages: bool = True   # run independent stages (web + ports) side by side (C5b)
    scan_mode: str = "passive"    # passive | active                        (C15)
    allow_injection: bool = False  # explicit opt-in for injection checks   (A5)
    # A web service on a non-standard port: httpx probes 80 and 443 for a bare host, so
    # without this a target like Juice Shop on :3000 is invisible. 0 = default ports only.
    seed_port: int = 0

    # Recon tuning. recon/stage.py reads these with getattr(...) so it keeps
    # working without them -- which meant that, until they existed here, they
    # could not be set at all: DNS resolution and bruteforce ran with no rate
    # limit and the VHost step (needs a wordlist) could never run.
    dns_rate_limit: int = 0        # DNS queries/second; 0 = the tool's own default
    max_permutations: int = 20000  # cap on generated permutation candidates
    bruteforce_wordlist: str = ""  # path; "" = the small built-in list
    resolvers_file: str = "resolvers.txt" if __import__("os").path.exists("resolvers.txt") else ""

    # CVE sources
    nvd_api_key: str = field(default="", repr=False)

    # Recon data sources (R2) - any of these may be empty; a source with no
    # key is skipped, never fatal (see marsadix.recon.sources for the pattern)
    virustotal_api_key: str = field(default="", repr=False)
    otx_api_key: str = field(default="", repr=False)
    chaos_api_key: str = field(default="", repr=False)

    # Alert channels (M12, M14, M18)
    discord_webhook: str = field(default="", repr=False)
    telegram_bot_token: str = field(default="", repr=False)
    telegram_chat_id: str = field(default="", repr=False)
    alert_min_confidence: str = ""   # low | medium | high   ("" = medium)
    alert_min_priority: str = ""     # low | medium | high | critical   ("" = high)
    alert_max_per_run: str = ""      # ("" = 25)

    def validate(self) -> None:
        if self.max_depth < 0:
            raise ConfigError("max_depth must be >= 0")
        if self.rate_limit < 1:
            raise ConfigError("rate_limit must be >= 1")
        if self.tool_timeout < 1:
            raise ConfigError("tool_timeout must be >= 1")
        if self.max_concurrent_tools < 1:
            raise ConfigError("max_concurrent_tools must be >= 1")
        if self.whatweb_threads < 0:
            raise ConfigError("whatweb_threads must be >= 0 (0 = derived from rate_limit)")
        if self.whatweb_chunk < 1:
            raise ConfigError("whatweb_chunk must be >= 1")
        if self.seed_port and not (1 <= self.seed_port <= 65535):
            raise ConfigError("seed_port must be 0 or a TCP port between 1 and 65535")
        self.scan_mode = normalize_mode(self.scan_mode)     # old config.toml values still work
        if self.scan_mode not in SCAN_MODES:
            raise ConfigError(f"scan_mode must be one of {SCAN_MODES}")
        if self.dns_rate_limit < 0:
            raise ConfigError("dns_rate_limit must be >= 0 (0 = tool default)")
        if self.max_permutations < 1:
            raise ConfigError("max_permutations must be >= 1")

    def has_source_key(self, name: str) -> bool:
        """Return whether a configured passive-recon source has a key."""
        return bool(getattr(self, f"{name}_api_key", ""))


def load_dotenv(path: str = ".env") -> dict:
    """
    Tiny .env reader (KEY=VALUE). Returns {name: value} for the variables
    Marsadix knows (ENV_MAP). Real environment variables win (see load_config).

    It deliberately does NOT write into os.environ. Every external tool a scan
    starts used to inherit os.environ, so every API key from .env was handed to
    every tool (subfinder, nmap, katana ...). Now the keys live only in the Config
    object inside the Marsadix process; a child tool receives a minimal
    environment (core/childenv.py) plus, at most, the one key it needs.

    Unknown variables (LD_PRELOAD, HTTPS_PROXY, PYTHONSTARTUP ...) are ignored and
    only their NAMES are logged, never their values.
    """
    p = Path(path)
    if not p.is_file():
        return {}
    try:
        text = read_text(p)
    except (ValueError, OSError) as e:
        raise ConfigError(f"cannot read {path}: {e}") from e
    values: dict = {}
    ignored = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if key.startswith("export "):
            key = key[len("export "):].strip()
        if key not in ENV_MAP:
            ignored.append(key)
            continue
        values.setdefault(key, value.strip().strip('"').strip("'"))
    if ignored:
        log.warning("%s: ignoring unknown variable(s): %s (only Marsadix's own settings are read)",
                    path, ", ".join(sorted(set(ignored))))
    return values


def warn_if_secrets_in_example(path: str = ".env.example") -> list:
    """
    `.env.example` is a TEMPLATE that is committed to git. If it holds real values for secret-looking
    settings, those keys are already in the repository history. Warn (names only, never values) and
    return the names so a test can check it.
    """
    p = Path(path)
    if not p.is_file():
        return []
    try:
        text = read_text(p)
    except (ValueError, OSError):
        return []
    leaked = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip().strip('"').strip("'")
        if value and key in ENV_MAP and any(w in key for w in ("KEY", "TOKEN", "WEBHOOK", "SECRET", "PASSWORD")):
            leaked.append(key)
    if leaked:
        log.warning("%s contains real-looking values for: %s. That file is committed to git: move the keys to .env "
                    "(git-ignored), empty them here, and rotate any key that was ever committed.",
                    path, ", ".join(leaked))
    return leaked


# [web_recon] is the table name; [member2] is its old name and is still accepted.
EXTENSION_TABLES = ("web_recon", "member2")


def load_config(path: Optional[str] = None) -> Config:
    """Load config. `path` None -> use ./config.toml if it exists."""
    dotenv = load_dotenv()
    warn_if_secrets_in_example()
    cfg = Config()
    known = {f.name: f for f in fields(Config)}

    toml_path = Path(path) if path else Path("config.toml")
    if toml_path.is_file():
        if tomllib is None:
            raise ConfigError(
                "Reading config.toml needs Python 3.11+. "
                "Upgrade Python or use environment variables instead.")
        try:
            data = tomllib.loads(read_text(toml_path))
            # Tables read by the Web Recon extension's own loader (marsadix.web_recon.config); the base
            # settings and the extension's settings can therefore live in ONE config.toml.
            for _table in EXTENSION_TABLES:
                data.pop(_table, None)
        except (ValueError, OSError) as e:          # tomllib.TOMLDecodeError is a ValueError
            raise ConfigError(f"cannot read {toml_path}: {e}") from e
        unknown = set(data) - set(known)
        if unknown:
            raise ConfigError(f"unknown keys in {toml_path}: {', '.join(sorted(unknown))}")
        secrets = sorted(k for k in data if not known[k].repr)          # fields declared repr=False
        if secrets:
            log.warning("%s contains secret setting(s) (%s): keep keys in .env, which git ignores, "
                        "not in a file that is easy to commit", toml_path, ", ".join(secrets))
        for k, v in data.items():
            want = type(getattr(cfg, k))
            if not isinstance(v, want):
                raise ConfigError(f"{k} in {toml_path} must be {want.__name__}")
            setattr(cfg, k, v)
    elif path:
        raise ConfigError(f"config file not found: {path}")

    for env, name in ENV_MAP.items():
        raw = os.environ.get(env) or dotenv.get(env)
        if not raw:
            continue
        want = type(getattr(cfg, name))
        if want is int:                      # environment values are always text
            try:
                setattr(cfg, name, int(raw))
            except ValueError:
                raise ConfigError(f"{env} must be a whole number, got {raw!r}") from None
        else:
            setattr(cfg, name, raw)

    cfg.validate()
    return cfg
