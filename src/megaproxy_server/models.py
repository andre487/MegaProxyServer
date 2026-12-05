from __future__ import annotations

import ipaddress
import re
from typing import Annotated, Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from .gost_auth import GOST_AUTH_PORT

Port = Annotated[int, Field(ge=1, le=65535)]
SshLogin = Annotated[str, Field(min_length=1, pattern=r"^[a-z_][a-z0-9_-]*$")]
RESERVED_SSH_USERS = {"root", "admin", "ansible", "ubuntu", "debian", "ec2-user"}


class AdminAccess(BaseModel):
    user: str = Field(min_length=1, pattern=r"^[a-z_][a-z0-9_-]*$")
    jump_host: str | None = None
    bootstrap_user: str | None = None
    bootstrap_auth: Literal["key", "password"] = "key"
    bootstrap_private_key_file: str | None = None
    port: Port = 22
    private_key_file: str
    public_key: str = ""

    @field_validator("jump_host")
    @classmethod
    def validate_jump_host(cls, value: str | None) -> str | None:
        if value is None:
            return None
        match = re.fullmatch(
            r"(?:[a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?"
            r"([a-zA-Z0-9_][a-zA-Z0-9_.-]*|\[[0-9a-fA-F:.]+\])(?::([0-9]{1,5}))?", value
        )
        if not match or value.lower() == "none":
            raise ValueError("jump_host must be an SSH destination: [user@]host[:port]")
        host, port = match.groups()
        if host.startswith("["):
            ipaddress.IPv6Address(host[1:-1])
        if port and not 1 <= int(port) <= 65535:
            raise ValueError("jump_host port must be between 1 and 65535")
        return value

    @property
    def jump_arg(self) -> str:
        return f"-o ProxyJump={self.jump_host}" if self.jump_host else ""

    @model_validator(mode="after")
    def forbid_root(self) -> AdminAccess:
        if self.user == "root":
            raise ValueError("the permanent administrative user must not be root")
        return self


class HttpsUser(BaseModel):
    name: str = Field(min_length=1, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=16)
    ssh_users: list[str] = Field(default_factory=list)
    client_config: dict[str, Any] = Field(default_factory=dict)


class ProbeResistance(BaseModel):
    enabled: bool = False
    mode: Literal["local_decoy", "status", "disabled"] = "disabled"
    status_code: int = Field(default=404, ge=400, le=599)
    site_title: str = "Personal site"
    knock: list[str] = Field(default_factory=list)


class Socks5Options(BaseModel):
    enabled: bool = False
    port: Port = 1080
    udp_port_min: int = Field(default=40000, ge=1024, le=65535)
    udp_port_max: int = Field(default=40100, ge=1024, le=65535)

    @model_validator(mode="after")
    def validate_udp_range(self) -> Socks5Options:
        if self.udp_port_min > self.udp_port_max:
            raise ValueError("SOCKS5 UDP port range must be ordered")
        return self


class HttpsService(BaseModel):
    enabled: bool = True
    endpoint: str
    title: str = Field(min_length=1, pattern=r"\S")
    port: Port = 443
    http3: bool = False
    masque_profiles: bool = False
    socks5: Socks5Options = Field(default_factory=Socks5Options)
    certificate: Literal["domain", "ip-acme", "self-signed"] = "domain"
    acme_email: str | None = None
    gost_version: str = "3.3.0"
    certbot_version: str = "v5.4.0"
    users: list[HttpsUser] = Field(min_length=1)
    probe_resistance: ProbeResistance = Field(default_factory=ProbeResistance)
    chain_entry: bool = False
    chain_exit: bool = False
    direct: bool = True
    chain_username: str = "megaproxy-chain"
    chain_password: str | None = None
    client_profile: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_acme(self) -> HttpsService:
        if self.certificate != "self-signed" and not self.acme_email:
            raise ValueError("acme_email is required for domain and IP certificates")
        if self.masque_profiles and not self.http3:
            raise ValueError("MASQUE profiles require HTTP/3")
        if self.socks5.enabled:
            if not self.direct:
                raise ValueError("SOCKS5 requires a direct HTTPS endpoint")
            if any(not 1 <= len(value.encode("utf-8")) <= 255 for user in self.users for value in (user.name, user.password)):
                raise ValueError("SOCKS5 credentials must contain 1 to 255 UTF-8 bytes")
        return self


class SshAuthentication(BaseModel):
    type: Literal["key", "password"]
    public_key: str | None = None
    password_hash: str | None = None
    password: str | None = None
    generated_private_key: str | None = None

    @model_validator(mode="after")
    def validate_material(self) -> SshAuthentication:
        if self.type == "key" and not self.public_key:
            raise ValueError("public_key is required for key authentication")
        if self.type == "password" and (not self.password_hash or not self.password):
            raise ValueError("password and password_hash are required for password authentication")
        return self


class SshUser(BaseModel):
    name: SshLogin
    authentication: SshAuthentication

    @model_validator(mode="after")
    def dedicated_account(self) -> SshUser:
        if self.name in RESERVED_SSH_USERS:
            raise ValueError("use a dedicated SSH proxy login, not a system account")
        return self


class SshService(BaseModel):
    enabled: bool = True
    generate_profile: bool = False
    title: str = Field(min_length=1, pattern=r"\S")
    port: Port = 22
    users: list[SshUser] = Field(min_length=1)
    removed_users: list[SshLogin] = Field(default_factory=list)
    max_startups: str = "10:30:60"
    per_source_max_startups: int = Field(default=5, ge=1, le=100)
    fail2ban: bool = True
    client_profile: dict[str, Any] = Field(default_factory=dict)


class ConfigApiService(BaseModel):
    enabled: bool = True
    endpoint: str = Field(min_length=1, max_length=253)
    port: Port = 443
    path: str = "/api/config"
    backend_port: int = Field(default=18081, ge=1024, le=65535)
    certificate: Literal["domain", "ip-acme"] = "domain"
    acme_email: str = Field(min_length=1)
    certbot_version: str = "v5.4.0"
    interval_minutes: int = Field(default=60, ge=1, le=10080)

    @model_validator(mode="after")
    def validate_endpoint(self) -> ConfigApiService:
        try:
            self.endpoint = str(ipaddress.ip_address(self.endpoint))
            is_ip = True
        except ValueError:
            is_ip = False
            self.endpoint = self.endpoint.lower()
            if not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in self.endpoint.split(".")):
                raise ValueError("config API endpoint must be a hostname or IP address")
        if is_ip != (self.certificate == "ip-acme"):
            raise ValueError("config API requires ip-acme for IP endpoints and domain for DNS endpoints")
        if not re.fullmatch(r"/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_.-]+", self.path) or self.path == "/robots.txt" or self.path.rsplit("/", 1)[-1] in {".", ".."}:
            raise ValueError("config API path must be an absolute path other than /robots.txt")
        if self.port == self.backend_port:
            raise ValueError("config API public and loopback ports must differ")
        if self.port == 80:
            raise ValueError("port 80 is reserved for ACME certificate issuance")
        return self


class Services(BaseModel):
    https: HttpsService | None = None
    ssh: SshService | None = None
    config_api: ConfigApiService | None = None

    @model_validator(mode="after")
    def any_enabled(self) -> Services:
        if not any((self.https, self.ssh, self.config_api)):
            raise ValueError("at least one service must be configured")
        if self.config_api and self.config_api.enabled and self.https and self.https.enabled:
            raise ValueError("deploy the config API on a separate host from the HTTPS proxy")
        return self


class Host(BaseModel):
    address: str
    local: bool = False
    admin: AdminAccess = Field(default_factory=AdminAccess)
    services: Services

    @model_validator(mode="after")
    def validate_users(self) -> Host:
        if self.local and self.admin.jump_host:
            raise ValueError("jump_host requires a remote host")
        https = self.services.https
        if https and https.enabled and https.socks5.enabled:
            ports = {self.admin.port, https.port, 18080, GOST_AUTH_PORT}
            if self.services.ssh and self.services.ssh.enabled:
                ports.add(self.services.ssh.port)
            if https.socks5.port in ports:
                raise ValueError("SOCKS5 port conflicts with another service")
        if self.services.config_api and self.services.config_api.enabled:
            ports = {self.admin.port}
            if https and https.enabled:
                ports.add(GOST_AUTH_PORT)
            if self.services.ssh and self.services.ssh.enabled:
                ports.add(self.services.ssh.port)
            if ports & {self.services.config_api.port, self.services.config_api.backend_port}:
                raise ValueError("Config API ports must differ from SSH and hashed authentication ports")
        if self.services.https:
            names = [user.name for user in self.services.https.users]
            if len(names) != len(set(names)):
                raise ValueError("HTTPS user names must be unique per host")
        if self.services.ssh:
            names = [user.name for user in self.services.ssh.users]
            if len(names) != len(set(names)):
                raise ValueError("SSH user names must be unique per host")
            if self.admin.user in names:
                raise ValueError("an SSH proxy user must not be the administrative user")
            if set(names) & set(self.services.ssh.removed_users):
                raise ValueError("an SSH proxy user cannot be both present and removed")
            forbidden = RESERVED_SSH_USERS | {self.admin.user, self.admin.bootstrap_user}
            if forbidden & set(self.services.ssh.removed_users):
                raise ValueError("cannot remove an administrative or reserved SSH account")
            if self.admin.bootstrap_user in names:
                raise ValueError("an SSH proxy user must not be the bootstrap user")
        return self


class HttpsChainPair(BaseModel):
    entry: str
    exit: str
    country_code: str = Field(pattern=r"^[A-Z]{2}$")
    hostname: str | None = None
    title: str = Field(min_length=1, pattern=r"\S")
    probe_resistance: ProbeResistance | None = None


class SshJumpPair(BaseModel):
    entry: str
    exit: str
    title: str = Field(min_length=1, pattern=r"\S")
    country_code: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")


class HttpsJumpPair(BaseModel):
    entry: str
    exit: str
    title: str = Field(min_length=1, pattern=r"\S")
    country_code: str | None = Field(default=None, pattern=r"^[A-Z]{2}$")


class Settings(BaseModel):
    manage_firewall: bool = True
    unattended_upgrades: bool = True
    https_chains_enabled: bool = False
    https_chain_domain: str | None = None
    https_chain_backend_port: Port = 10443
    https_chain_pairs: list[HttpsChainPair] = Field(default_factory=list)
    ssh_jump_pairs: list[SshJumpPair] = Field(default_factory=list)
    https_jump_pairs: list[HttpsJumpPair] = Field(default_factory=list)
    client_config: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_https_chains(self) -> Settings:
        if self.https_chains_enabled and not self.https_chain_domain:
            raise ValueError("https_chain_domain is required when HTTPS chains are enabled")
        return self


class ProxyUsers(BaseModel):
    https: list[HttpsUser] = Field(default_factory=list)
    ssh: list[SshUser] = Field(default_factory=list)
    removed_ssh: list[SshLogin] = Field(default_factory=list)


class Inventory(BaseModel):
    version: int = 1
    settings: Settings = Field(default_factory=Settings)
    users: ProxyUsers = Field(default_factory=ProxyUsers)
    hosts: dict[str, Host]

    @model_validator(mode="before")
    @classmethod
    def migrate_and_distribute_users(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data
        data = dict(data)
        hosts = {
            name: host.model_dump(mode="python") if isinstance(host, BaseModel) else host
            for name, host in data.get("hosts", {}).items()
        }
        data["hosts"] = hosts
        users = data.get("users")
        if isinstance(users, BaseModel):
            users = users.model_dump(mode="python")
            data["users"] = users
        if users is None:
            collected: dict[str, dict[str, Any]] = {"https": {}, "ssh": {}}
            removed: set[str] = set()
            for host in hosts.values():
                services = host.get("services", {})
                for kind in ("https", "ssh"):
                    service = services.get(kind)
                    if not service:
                        continue
                    for user in service.get("users", []):
                        name = user["name"]
                        previous = collected[kind].get(name)
                        if previous is not None and previous != user:
                            raise ValueError(f"conflicting {kind.upper()} credentials for global user {name!r}")
                        collected[kind][name] = user
                    if kind == "ssh":
                        removed.update(service.get("removed_users", []))
            users = {
                "https": list(collected["https"].values()),
                "ssh": list(collected["ssh"].values()),
                "removed_ssh": sorted(removed),
            }
            data["users"] = users
        for host in hosts.values():
            services = host.get("services", {})
            if services.get("https") is not None:
                services["https"]["users"] = users.get("https", [])
            if services.get("ssh") is not None:
                services["ssh"]["users"] = users.get("ssh", [])
                services["ssh"]["removed_users"] = users.get("removed_ssh", [])
        return data

    @model_validator(mode="after")
    def hosts_not_empty(self) -> Inventory:
        if not self.hosts:
            raise ValueError("at least one host is required")
        from .inventory import https_routes
        for name, host in self.hosts.items():
            https = host.services.https
            if not https or not https.enabled:
                continue
            routes = https_routes(self, name)
            if not routes:
                raise ValueError(f"enabled HTTPS host {name!r} requires at least one route")
            tcp_ports = {host.admin.port}
            if host.services.ssh and host.services.ssh.enabled:
                tcp_ports.add(host.services.ssh.port)  # Both ports belong to the same sshd.
            listeners = [https.port, GOST_AUTH_PORT] + [route["port"] for route in routes]
            if any(route["probe_resistance"]["enabled"] for route in routes):
                listeners.append(18080)
            if https.certificate != "self-signed":
                listeners.append(80)
            if https.socks5.enabled:
                listeners.append(https.socks5.port)
            for port in listeners:
                if not 1 <= port <= 65535 or port in tcp_ports:
                    raise ValueError(f"HTTPS listener port {port} conflicts or is out of range on {name!r}")
                tcp_ports.add(port)
            if https.http3 and not https.direct:
                raise ValueError("HTTP/3 requires a direct HTTPS route")
            if https.socks5.enabled and any(https.socks5.udp_port_min <= route["http3_port"] <= https.socks5.udp_port_max for route in routes if route["http3_port"]):
                raise ValueError("SOCKS5 UDP range conflicts with HTTP/3")
        forbidden_removals = RESERVED_SSH_USERS | {
            value for host in self.hosts.values() for value in (host.admin.user, host.admin.bootstrap_user)
        }
        if forbidden_removals & set(self.users.removed_ssh):
            raise ValueError("cannot remove an administrative or reserved SSH account")
        api_services = [host.services.config_api for host in self.hosts.values() if host.services.config_api and host.services.config_api.enabled]
        if len(api_services) > 8:
            raise ValueError("subscriptions support at most eight config API endpoints")
        api_endpoints = [(api.endpoint.lower(), api.port, api.path) for api in api_services]
        if len(api_endpoints) != len(set(api_endpoints)):
            raise ValueError("config API endpoints must be unique")
        ssh_names = {user.name for user in self.users.ssh}
        seen_https_jumps = set()
        for pair in self.settings.https_jump_pairs:
            identity = (pair.entry, pair.exit)
            if identity in seen_https_jumps:
                raise ValueError("duplicate HTTPS jump pair")
            seen_https_jumps.add(identity)
            if pair.entry == pair.exit:
                raise ValueError("HTTPS jump entry and exit must differ")
            for name in identity:
                if name not in self.hosts:
                    raise ValueError(f"unknown host in HTTPS jump pair: {name!r}")
                service = self.hosts[name].services.https
                if not service or not service.enabled or not service.direct:
                    raise ValueError(f"HTTPS jump host {name!r} must have an enabled direct endpoint")
        seen_jumps = set()
        for pair in self.settings.ssh_jump_pairs:
            identity = (pair.entry, pair.exit)
            if identity in seen_jumps:
                raise ValueError("duplicate SSH jump pair")
            seen_jumps.add(identity)
            if pair.entry == pair.exit:
                raise ValueError("SSH jump entry and exit must differ")
            for name in identity:
                if name not in self.hosts:
                    raise ValueError(f"unknown host in SSH jump pair: {name!r}")
                service = self.hosts[name].services.ssh
                if not service or not service.enabled:
                    raise ValueError(f"SSH jump host {name!r} is not enabled")
        for kind in ("https", "ssh"):
            names = [user.name for user in getattr(self.users, kind)]
            if len(names) != len(set(names)):
                raise ValueError(f"global {kind.upper()} user names must be unique")
        for user in self.users.https:
            if len(user.ssh_users) != len(set(user.ssh_users)):
                raise ValueError(f"duplicate SSH links for HTTPS user {user.name!r}")
            unknown = set(user.ssh_users) - ssh_names
            if unknown:
                raise ValueError(f"unknown SSH users linked to HTTPS user {user.name!r}: {', '.join(sorted(unknown))}")
        if any((host.services.https and host.services.https.enabled) or (host.services.config_api and host.services.config_api.enabled) for host in self.hosts.values()) and not self.users.https:
            raise ValueError("at least one global HTTPS user is required")
        if any(host.services.ssh and host.services.ssh.enabled for host in self.hosts.values()) and not self.users.ssh:
            raise ValueError("at least one global SSH user is required")
        if self.settings.https_chains_enabled:
            https_hosts = [host for host in self.hosts.values() if host.services.https and host.services.https.enabled]
            for host in https_hosts:
                https = host.services.https
                if (https.chain_entry or https.chain_exit) and https.certificate != "domain":
                    raise ValueError("HTTPS chain hosts require domain ACME certificates")
                if https.chain_exit and not https.chain_password:
                    raise ValueError("every HTTPS chain exit requires chain_password")
            seen_pairs = set()
            for pair in self.settings.https_chain_pairs:
                identity = (pair.entry, pair.exit)
                if identity in seen_pairs:
                    raise ValueError("duplicate HTTPS chain pair")
                seen_pairs.add(identity)
                if pair.entry == pair.exit:
                    raise ValueError("HTTPS chain entry and exit must differ")
                if pair.entry not in self.hosts or pair.exit not in self.hosts:
                    raise ValueError(f"unknown host in HTTPS chain pair {pair.entry!r} -> {pair.exit!r}")
                entry = self.hosts[pair.entry].services.https
                exit_service = self.hosts[pair.exit].services.https
                if not entry or not entry.enabled or not entry.chain_entry:
                    raise ValueError(f"HTTPS chain entry {pair.entry!r} is not enabled as an entry")
                if not exit_service or not exit_service.enabled or not exit_service.chain_exit:
                    raise ValueError(f"HTTPS chain exit {pair.exit!r} is not enabled as an exit")
        return self
