from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

import questionary
from pydantic import ValidationError

from .bootstrap import bootstrap, validate_admin_key
from .export import export_profiles, jump_candidates
from .generate import generate
from .hooks import run_hooks
from .inventory import DEFAULT_INVENTORY, ROOT, discover, load, save, write_ansible_inventory
from .summary import render_summary
from .users import active_users, remove_users
from .wizard import create_inventory, link_users


class ExtendLimit(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None):
        previous = getattr(namespace, self.dest, None)
        setattr(namespace, self.dest, f"{previous},{values}" if previous else values)


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description="Configure MegaProxy HTTPS and SSH servers")
    result.add_argument("--inventory", "-i", help="Inventory configuration path")
    result.add_argument("--no-hooks", action="store_true", help="Do not run local hooks")
    sub = result.add_subparsers(dest="command")
    commands = []
    commands.append(sub.add_parser("inventory", help="Create a new inventory"))
    commands.append(sub.add_parser("setup-local", help="Interactively provision this server (root)"))
    commands.append(sub.add_parser("add-host", help="Add hosts to the existing inventory"))
    initial = sub.add_parser("bootstrap", help="Create and verify permanent administrative access")
    initial.add_argument("--limit", action=ExtendLimit, help="Exact host names, comma-separated or repeated")
    commands.append(initial)
    commands.append(sub.add_parser("validate", help="Validate inventory and Ansible syntax"))
    commands.append(sub.add_parser("check", help="Run the complete local/CI test suite"))
    for name in ("plan", "apply", "verify"):
        command = sub.add_parser(name)
        commands.append(command)
        command.add_argument("--limit", action=ExtendLimit, help="Host selection; repeat to include more hosts")
        command.add_argument("--tags")
    export = sub.add_parser("export")
    commands.append(export)
    export.add_argument("--output", default=".generated/megaproxy-profiles.json")
    export.add_argument("--all-jumps", action="store_true", help="Compatibility flag; only configured jump pairs are exported")
    configs = sub.add_parser("configs", help="Generate all supported client configuration formats")
    commands.append(configs)
    configs.add_argument("--output-dir", default=".generated/configs")
    bundle = sub.add_parser("config-bundle", help="Prepare hashed access records and encrypted config API data")
    commands.append(bundle)
    bundle.add_argument("--output", default=".generated/config-api.json")
    summary = sub.add_parser("summary", help="Print credentials for a password manager")
    commands.append(summary)
    summary.add_argument("login", nargs="?", help="Show only this login")
    commands.append(sub.add_parser("list-users", help="List proxy users configured in inventory"))
    commands.append(sub.add_parser("remove-users", help="Remove one or more proxy user accounts"))
    commands.append(sub.add_parser("link-users", help="Choose SSH accounts for each HTTPS user"))
    commands.append(sub.add_parser("vault-secrets", help="Encrypt only secret inventory fields with Ansible Vault"))
    commands.append(sub.add_parser("jumps", help="List configured SSH jump chains"))
    for command in commands:
        command.add_argument("--no-hooks", action="store_true", default=argparse.SUPPRESS, help=argparse.SUPPRESS)
    return result


def choose_inventory(explicit: str | None, force_create: bool = False) -> Path:
    path = discover(explicit)
    if force_create:
        target = Path(explicit).expanduser().resolve() if explicit else DEFAULT_INVENTORY
        create_inventory(target)
        return target
    if path:
        return path
    choice = questionary.select("No inventory was found", choices=["Create inventory.yml in the current directory", "Use another path"]).ask()
    if choice is None:
        raise KeyboardInterrupt
    if choice.startswith("Create"):
        create_inventory(DEFAULT_INVENTORY)
        return DEFAULT_INVENTORY
    selected = questionary.path("Inventory path").ask()
    if not selected:
        raise KeyboardInterrupt
    return Path(selected).expanduser().resolve()


def run_ansible(path: Path, playbook: str, *, check: bool = False, limit: str | None = None, tags: str | None = None) -> int:
    inventory = load(path)
    generated = write_ansible_inventory(path, inventory, prepare_services=playbook == "site.yml")
    if playbook == "site.yml" and not check:
        from ansible.inventory.manager import InventoryManager
        from ansible.parsing.dataloader import DataLoader
        selected = InventoryManager(loader=DataLoader(), sources=[str(generated)])
        if limit:
            selected.subset(limit)
        for target in selected.get_hosts("all"):
            validate_admin_key(inventory.hosts[target.name])
    command = ["ansible-playbook", "-i", str(generated), str(ROOT / "playbooks" / playbook)]
    if check:
        command += ["--check", "--diff"]
    if limit:
        command += ["--limit", limit]
    if tags:
        command += ["--tags", tags]
    return subprocess.run(command, cwd=ROOT).returncode


def interactive_command() -> str:
    value = questionary.select("MegaProxy Server", choices=[questionary.Choice("Add a host", "add-host"), questionary.Choice("Bootstrap administrative access", "bootstrap"), questionary.Choice("Validate configuration", "validate"), questionary.Choice("Plan changes", "plan"), questionary.Choice("Apply configuration", "apply"), questionary.Choice("Verify configured servers (after apply)", "verify"), questionary.Choice("Encrypt inventory secrets with Ansible Vault", "vault-secrets"), questionary.Choice("List proxy users", "list-users"), questionary.Choice("Remove proxy users", "remove-users"), questionary.Choice("Link HTTPS users to SSH accounts", "link-users"), questionary.Choice("Show credential summary", "summary"), questionary.Choice("Generate all client configuration formats", "configs"), questionary.Choice("Export MegaProxy profiles", "export"), questionary.Choice("List configured SSH jump chains", "jumps")]).ask()
    if value is None:
        raise KeyboardInterrupt
    return value


def validate_removals(candidates, selected):
    if not selected:
        return "Select at least one user"
    selected_keys = {(item.service, item.login) for item in selected}
    remaining = [item for item in candidates if (item.service, item.login) not in selected_keys]
    groups = {item.service for item in candidates}
    empty = sorted(service for service in groups if not any(item.service == service for item in remaining))
    if empty:
        return f"Keep at least one user or disable the service explicitly: {', '.join(empty)}"
    return True


def run_checks() -> int:
    checks = [
        ["ruff", "check", "."],
        ["pytest"],
        ["python", "-m", "compileall", "-q", "src"],
        ["ansible-playbook", "--syntax-check", "-i", "localhost,", "playbooks/site.yml"],
        ["ansible-playbook", "--syntax-check", "-i", "localhost,", "playbooks/bootstrap.yml"],
        ["ansible-playbook", "--syntax-check", "-i", "localhost,", "playbooks/verify.yml"],
    ]
    for command in checks:
        print(f"+ {' '.join(command)}", flush=True)
        result = subprocess.run(command, cwd=ROOT)
        if result.returncode:
            return result.returncode
    return 0


def main() -> None:
    args = parser().parse_args()
    try:
        if args.command == "check":
            raise SystemExit(run_checks())
        if args.command == "setup-local":
            from .local_setup import setup_local
            raise SystemExit(setup_local(discover(args.inventory) or DEFAULT_INVENTORY))
        path = choose_inventory(args.inventory, args.command == "inventory")
        if args.command == "inventory":
            print(f"Created {path}")
            return
        command = args.command or interactive_command()
        inventory = load(path)
        if command == "add-host":
            create_inventory(path, existing=inventory)
            print(f"Updated {path}")
            return
        if command == "bootstrap":
            raise SystemExit(bootstrap(path, inventory, getattr(args, "limit", None)))
        if command == "vault-secrets":
            save(path, inventory, encrypt=True)
            print(f"Encrypted secret fields in {path}")
            return
        if command == "link-users":
            link_users(inventory)
            save(path, inventory)
            print(f"Updated SSH account links in {path}")
            return
        if command == "list-users":
            for user in active_users(inventory):
                print(user.label)
            return
        if command == "remove-users":
            candidates = active_users(inventory)
            if not candidates:
                print("There are no proxy users to remove.")
                return
            selected = questionary.checkbox(
                "Proxy users to remove",
                choices=[questionary.Choice(item.label, item) for item in candidates],
                validate=lambda values: validate_removals(candidates, values),
            ).ask()
            if selected is None:
                raise KeyboardInterrupt
            remove_users(inventory, selected)
            save(path, inventory)
            print(f"Marked {len(selected)} user(s) for removal. Run 'mega-proxy apply' to update servers.")
            return
        if command == "summary":
            login = getattr(args, "login", None)
            output = render_summary(inventory, login)
            if not output:
                print(f"No credentials found for login: {login}", file=sys.stderr)
                raise SystemExit(2)
            print(output, end="")
            return
        if command == "jumps":
            print(json.dumps(jump_candidates(inventory), indent=2))
            return
        if command == "export":
            output = Path(getattr(args, "output", ".generated/megaproxy-profiles.json"))
            export_profiles(inventory, output)
            print(f"Exported profiles to {output}")
            return
        if command == "configs":
            output_dir = Path(getattr(args, "output_dir", ".generated/configs")).resolve()
            changed = generate(path, output_dir)
            state = "updated" if changed else "already up to date"
            print(f"Client configurations are {state}: {output_dir}")
            return
        if command == "config-bundle":
            from .config_bundle import write_bundle
            output = Path(args.output).resolve()
            write_bundle(inventory, output)
            print(f"Prepared encrypted config API data: {output}")
            return
        if command == "validate":
            generated = write_ansible_inventory(path, inventory)
            print(f"Inventory is valid: {len(inventory.hosts)} host(s)")
            code = subprocess.run(["ansible-inventory", "-i", str(generated), "--graph"], cwd=ROOT).returncode
            if code == 0:
                code = subprocess.run(["ansible-playbook", "-i", str(generated), str(ROOT / "playbooks" / "site.yml"), "--syntax-check"], cwd=ROOT).returncode
            raise SystemExit(code)
        limit = getattr(args, "limit", None)
        if command == "apply" and any(host.admin.bootstrap_user for host in inventory.hosts.values()):
            code = bootstrap(path, inventory, limit)
            if code:
                raise SystemExit(code)
        code = run_ansible(path, "verify.yml" if command == "verify" else "site.yml", check=command == "plan", limit=limit, tags=getattr(args, "tags", None))
        if code == 0 and command == "apply" and not args.no_hooks:
            inventory = load(path)
            generated = write_ansible_inventory(path, inventory)
            code = run_hooks(ROOT, "post-config-change", path, generated)
        raise SystemExit(code)
    except (ValidationError, FileNotFoundError, ValueError) as error:
        detail = json.dumps(error.errors(include_input=False, include_context=False, include_url=False)) if isinstance(error, ValidationError) else str(error)
        print(f"Configuration error: {detail}", file=sys.stderr)
        raise SystemExit(2) from error
    except KeyboardInterrupt:
        print("\nCancelled", file=sys.stderr)
        raise SystemExit(130) from None
