from __future__ import annotations

import getpass
import hashlib
import io
import ipaddress
import json
import os
import re
import shlex
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from ansible.constants import DEFAULT_VAULT_ID_MATCH
from ansible.parsing.vault import VaultLib, VaultSecret
from ruamel.yaml import YAML

from .gost_auth import GOST_AUTH_PORT, hash_users
from .models import Inventory
from .secrets import public_key

ROOT = Path(__file__).resolve().parents[2]
LOCAL_SSH_ARGS = (
    "-o StrictHostKeyChecking=yes -o UserKnownHostsFile="
    + shlex.quote(str(ROOT / ".secrets/local-known-hosts"))
)
DEFAULT_INVENTORY = Path.cwd() / "inventory.yml"
POINTER_FILE = Path.cwd() / "inventory-path"
_vault_secret: VaultSecret | None = None


class VaultValue(str):
    pass


def discover(explicit: str | None = None) -> Path | None:
    if explicit:
        return Path(explicit).expanduser().resolve()
    if POINTER_FILE.is_file():
        value = POINTER_FILE.read_text(encoding="utf-8").strip()
        if value:
            return Path(value).expanduser().resolve()
    if DEFAULT_INVENTORY.is_file():
        return DEFAULT_INVENTORY.resolve()
    return None


def remember(path: Path) -> None:
    path = path.resolve()
    if path != DEFAULT_INVENTORY.resolve():
        POINTER_FILE.write_text(f"{path}\n", encoding="utf-8")
        os.chmod(POINTER_FILE, 0o600)


def load(path: Path) -> Inventory:
    content = path.read_bytes()
    if content.startswith(b"$ANSIBLE_VAULT;"):
        content = _vault().decrypt(content)
    yaml = YAML(typ="safe")
    yaml.constructor.add_constructor(
        "!vault",
        lambda loader, node: _vault().decrypt(loader.construct_scalar(node).encode()).decode(),
    )
    raw: Any = yaml.load(content.decode())
    return Inventory.model_validate(raw)


def save(
    path: Path,
    inventory: Inventory,
    *,
    remember_location: bool = False,
    encrypt: bool | None = None,
    vault_password: str | None = None,
) -> None:
    yaml = YAML()
    yaml.indent(mapping=2, sequence=4, offset=2)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = inventory.model_dump(mode="json", exclude_none=True)
    for host in data["hosts"].values():
        if host["services"].get("https"):
            host["services"]["https"].pop("users", None)
        if host["services"].get("ssh"):
            host["services"]["ssh"].pop("users", None)
            host["services"]["ssh"].pop("removed_users", None)
    stream = io.StringIO()
    yaml.dump(data, stream)
    previous = path.read_bytes() if path.is_file() else b""
    was_encrypted = previous.startswith(b"$ANSIBLE_VAULT;") or b"!vault" in previous
    should_encrypt = was_encrypted if encrypt is None else encrypt
    if should_encrypt:
        secret = VaultSecret(vault_password.encode()) if vault_password is not None else _vault_secret_value()
        vault = VaultLib([(DEFAULT_VAULT_ID_MATCH, secret)])
        _encrypt_secret_fields(data, vault, secret)
        stream = io.StringIO()
        yaml.representer.add_representer(
            VaultValue,
            lambda representer, value: representer.represent_scalar("!vault", str(value), style="|"),
        )
        yaml.dump(data, stream)
    atomic_write(path, stream.getvalue())
    if remember_location:
        remember(path)


def atomic_write(path: Path, content: str) -> None:
    """Replace a secret file only after a complete, private write succeeds."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def _vault_secret_value() -> VaultSecret:
    global _vault_secret
    if _vault_secret is not None:
        return _vault_secret
    password_file = os.environ.get("ANSIBLE_VAULT_PASSWORD_FILE")
    if password_file:
        password = Path(password_file).expanduser().read_text(encoding="utf-8").strip()
    else:
        password = getpass.getpass("Ansible Vault password: ")
    _vault_secret = VaultSecret(password.encode())
    return _vault_secret


def _vault() -> VaultLib:
    return VaultLib([(DEFAULT_VAULT_ID_MATCH, _vault_secret_value())])


def _encrypt_secret_fields(data: dict[str, Any], vault: VaultLib, secret: VaultSecret) -> None:
    def encrypted(value: str) -> VaultValue:
        return VaultValue(vault.encrypt(value, secret).decode())

    for user in data.get("users", {}).get("https", []):
        user["password"] = encrypted(user["password"])
    for user in data.get("users", {}).get("ssh", []):
        authentication = user["authentication"]
        for key in ("password", "password_hash"):
            if authentication.get(key):
                authentication[key] = encrypted(authentication[key])
    for host in data.get("hosts", {}).values():
        https = host.get("services", {}).get("https")
        if https and https.get("chain_password"):
            https["chain_password"] = encrypted(https["chain_password"])
    configs = [data.get("settings", {}).get("client_config", {})]
    configs.extend(user.get("client_config", {}) for user in data.get("users", {}).get("https", []))
    for config in configs:
        for profile in config.get("profiles", []):
            proxy = profile.get("proxy", {})
            for node in (proxy, proxy.get("jump", {})):
                for key in ("password", "privateKey"):
                    if node.get(key):
                        node[key] = encrypted(node[key])


def https_routes(inventory: Inventory, name: str) -> list[dict[str, Any]]:
    host = inventory.hosts[name]
    https = host.services.https
    if not https or not https.enabled:
        return []
    routes: list[dict[str, Any]] = []
    entry_title = https.title
    if https.direct:
        routes.append({"name": "direct", "hostname": https.endpoint, "is_ip": _is_ip(https.endpoint), "title": entry_title, "country_code": name.removeprefix("proxy_").split("_", 1)[0].upper(), "port": inventory.settings.https_chain_backend_port, "chain": None, "probe_resistance": https.probe_resistance.model_dump(mode="json")})
    if inventory.settings.https_chains_enabled and https.chain_entry:
        configured_pairs = [pair for pair in inventory.settings.https_chain_pairs if pair.entry == name]
        allowed_exits = {pair.exit for pair in configured_pairs}
        pair_hostnames = {pair.exit: pair.hostname for pair in configured_pairs}
        pair_titles = {pair.exit: pair.title for pair in configured_pairs}
        pair_country_codes = {pair.exit: pair.country_code for pair in configured_pairs}
        pair_probe_resistance = {pair.exit: pair.probe_resistance for pair in configured_pairs}
        exits = [
            (exit_name, exit_host.services.https)
            for exit_name, exit_host in sorted(inventory.hosts.items())
            if exit_name != name and exit_host.services.https and exit_host.services.https.enabled and exit_host.services.https.chain_exit
            and exit_name in allowed_exits
        ]
        for index, (exit_name, exit_https) in enumerate(exits, start=len(routes)):
            probe_resistance = pair_probe_resistance.get(exit_name) or https.probe_resistance
            route_hostname = pair_hostnames.get(exit_name) or f"{_dns_label(name)}-via-{_dns_label(exit_name)}.{inventory.settings.https_chain_domain}"
            routes.append({
                "name": f"via-{exit_name}",
                "hostname": route_hostname,
                "is_ip": _is_ip(route_hostname),
                "title": pair_titles[exit_name],
                "country_code": pair_country_codes.get(exit_name) or exit_name.removeprefix("proxy_").split("_", 1)[0].upper(),
                "port": inventory.settings.https_chain_backend_port + index,
                "chain": {"host": exit_https.endpoint, "port": exit_https.port, "username": exit_https.chain_username, "password": exit_https.chain_password},
                "probe_resistance": probe_resistance.model_dump(mode="json"),
            })
    for route in routes:
        route["country_code"] = route["country_code"] if re.fullmatch(r"[A-Z]{2}", route["country_code"]) else ""
        route["http3_port"] = https.port if https.http3 and not route["chain"] else None
    return routes


def _dns_label(value: str) -> str:
    return re.sub(r"[^a-z0-9-]+", "-", value.lower()).strip("-")


def https_profile_routes(inventory: Inventory) -> list[tuple[str, dict[str, Any]]]:
    routes = {(name, route["name"]): route
              for name in inventory.hosts for route in https_routes(inventory, name)}
    direct = [(name, route) for (name, kind), route in routes.items() if kind == "direct"]
    chains = [(pair.entry, routes[(pair.entry, f"via-{pair.exit}")])
              for pair in inventory.settings.https_chain_pairs
              if (pair.entry, f"via-{pair.exit}") in routes]
    return direct + chains


def https_jump_routes(inventory: Inventory) -> list[dict[str, Any]]:
    routes = []
    for pair in inventory.settings.https_jump_pairs:
        exit_route = next(r for r in https_routes(inventory, pair.exit) if r["name"] == "direct")
        routes.append({
            "entry": pair.entry, "exit": pair.exit,
            "title": pair.title,
            "country_code": pair.country_code or exit_route["country_code"],
        })
    return routes


def ssh_jump_routes(inventory: Inventory) -> list[dict[str, Any]]:
    return [dict(pair.model_dump(),
                 country_code=pair.country_code or pair.exit.removeprefix("proxy_").split("_", 1)[0].upper())
            for pair in inventory.settings.ssh_jump_pairs]


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def ansible_inventory(inventory: Inventory) -> dict[str, Any]:
    hosts: dict[str, Any] = {}
    public_https_hosts: list[dict[str, Any]] = []
    for name, host in inventory.hosts.items():
        services = host.services.model_dump(mode="json", exclude_none=True)
        routes: list[dict[str, Any]] = []
        https = host.services.https
        if https and https.enabled:
            routes = https_routes(inventory, name)
            services["https"]["routes"] = routes
            variables_public_routes = [
                {"name": route["name"], "hostname": route["hostname"], "port": https.port, "backend_port": route["port"], "probe_resistance_enabled": route["probe_resistance"]["enabled"]}
                for route in routes
            ]
            services["https"]["machine_auth"] = (
                {"username": https.chain_username, "password": https.chain_password}
                if inventory.settings.https_chains_enabled and https.chain_exit else None
            )
            for route in routes:
                public_https_hosts.append(
                    {
                        "name": name if route["name"] == "direct" else f"{name}_{route['name']}",
                        "host": route["hostname"],
                        "port": https.port,
                        "code": route["country_code"],
                        "title": route["title"],
                    }
                )
        variables: dict[str, Any] = {
            "ansible_host": "127.0.0.1" if host.local else host.address,
            "ansible_user": host.admin.bootstrap_user or host.admin.user,
            "ansible_port": host.admin.port,
            "megaproxy_admin": host.admin.model_dump(mode="json", exclude_none=True),
            "megaproxy_settings": inventory.settings.model_dump(mode="json"),
            "megaproxy_services": services,
        }
        if not host.admin.public_key:
            try:
                variables["megaproxy_admin"]["public_key"] = public_key(Path(host.admin.private_key_file))
            except (OSError, subprocess.CalledProcessError) as error:
                raise ValueError(f"Cannot derive administrative public key for {name}; check private_key_file") from error
        if host.services.config_api:
            from .config_bundle import public_url
            variables["megaproxy_config_api_url"] = public_url(host.services.config_api)
        if host.local:
            variables["ansible_ssh_common_args"] = LOCAL_SSH_ARGS
        elif host.admin.jump_host:
            variables["ansible_ssh_common_args"] = (
                host.admin.jump_arg + " {{ lookup('ansible.builtin.env', 'ANSIBLE_SSH_COMMON_ARGS') }}"
            )
        if https and https.enabled:
            variables["megaproxy_gost_auth_port"] = GOST_AUTH_PORT
            variables["megaproxy_https_public_routes"] = variables_public_routes
        variables["ansible_ssh_private_key_file"] = (
            host.admin.bootstrap_private_key_file or host.admin.private_key_file
            if host.admin.bootstrap_user else host.admin.private_key_file
        )
        if host.services.https:
            try:
                ipaddress.ip_address(host.services.https.endpoint)
                variables["megaproxy_https_san_type"] = "IP"
            except ValueError:
                variables["megaproxy_https_san_type"] = "DNS"
        hosts[name] = variables
    return {
        "all": {
            "vars": {
                "ansible_python_interpreter": "/usr/bin/python3",
                "megaproxy_users": inventory.users.model_dump(mode="json"),
                "megaproxy_public_https_hosts": public_https_hosts,
            },
            "hosts": hosts,
        }
    }


def write_ansible_inventory(source: Path, inventory: Inventory, *, prepare_services: bool = False) -> Path:
    target = ROOT / ".generated" / f"{source.stem}.ansible.yml"
    target.parent.mkdir(parents=True, exist_ok=True)
    data = ansible_inventory(inventory)
    if any(host.services.config_api and host.services.config_api.enabled for host in inventory.hosts.values()):
        bundle_path = target.with_suffix(".config-api.json")
        data["all"]["vars"]["megaproxy_config_api_bundle_file"] = str(bundle_path)
        if prepare_services:
            from .config_bundle import write_bundle
            write_bundle(inventory, bundle_path)
    for name, host in inventory.hosts.items():
        https = host.services.https
        if not https or not https.enabled:
            continue
        auth_path = target.parent / 'gost-auth' / f'{hashlib.sha256(name.encode()).hexdigest()}.json'
        data['all']['hosts'][name]['megaproxy_gost_auth_users_file'] = str(auth_path)
        if prepare_services:
            passwords = {user.name: user.password for user in https.users}
            machine = data['all']['hosts'][name]['megaproxy_services']['https']['machine_auth']
            if machine:
                passwords[machine['username']] = machine['password']
            previous = json.loads(auth_path.read_text()) if auth_path.is_file() else {}
            hashes = hash_users(passwords, previous)
            content = json.dumps(hashes, sort_keys=True, indent=2) + '\n'
            if not auth_path.is_file() or auth_path.read_text() != content:
                atomic_write(auth_path, content)
    yaml = YAML()
    with target.open("w", encoding="utf-8") as stream:
        yaml.dump(data, stream)
    os.chmod(target, 0o600)
    return target
