"""Grrrds for Hermes. Reads files and judges actions; makes no network calls."""
from __future__ import annotations

import webbrowser

from hermes_sdk import CliArgument, CliContext, CliResult, CommandContext, HookContext, Plugin, tool, turn
from hermes_sdk.hooks import AddContext, RequestApproval, ToolBlock, ToolProposed, TurnInput

from . import core
from .engine.baseline import Store

plugin = Plugin()


def _place(ctx):
    """Where this profile keeps Grrrds' own notes, and the Hermes folder to check."""
    return Store(ctx.services.data_dir), ctx.services.profile_home


@plugin.on(tool.before_call)
def before_tool(ctx: HookContext, event: ToolProposed):
    # An error in here is safe: Hermes refuses the action when this function fails.
    action, message, rule = core.judge(*_place(ctx), event.tool_name, dict(event.args or {}), event.session_id or "")
    if action == "block":
        return ToolBlock(message)
    return RequestApproval(message, rule) if action else None


@plugin.on(turn.before_start)
def each_turn(ctx: HookContext, event: TurnInput):
    text = core.notice(*_place(ctx), ctx.services.policy.version())
    return AddContext(text) if text else None


@plugin.command("grrrds", "Check skills, plugins and connectors", args_hint="[check | report ID]")
def slash(ctx: CommandContext, raw_args: str) -> str:
    return core.slash(*_place(ctx), raw_args, ctx.services.policy.version())


@plugin.cli_command("grrrds scan", "Check skills, plugins and connectors")
def scan(ctx: CliContext, args) -> CliResult:
    items = core.scan(*_place(ctx))
    return CliResult(core.summary(items), 1 if any(i.verdict == "danger" for i in items) else 0)


@plugin.cli_command("grrrds check", "Check this Hermes setup for known vulnerabilities, risky settings and overdue updates")
def check(ctx: CliContext, args) -> CliResult:
    return CliResult(*core.setup_text(ctx.services.profile_home, ctx.services.policy.version()))


@plugin.cli_command("grrrds trust", "Approve an item by its ID, or --all that aren't marked Stop", arguments=(
    CliArgument("id", "The item's ID, from scan", optional=True),
    CliArgument("--all", "Approve everything new that isn't marked Stop", flag=True),
    CliArgument("--force", "Allow approving an item marked Stop, by its ID", flag=True)))
def trust(ctx: CliContext, args) -> CliResult:
    return CliResult(*core.trust(*_place(ctx), args["id"], bool(args["all"]), bool(args["force"])))


@plugin.cli_command("grrrds dashboard", "Build the dashboard page on this computer", arguments=(
    CliArgument("--with", "Add another device's export", repeat=True),
    CliArgument("--no-open", "Don't open it in the browser", flag=True)))
def show_dashboard(ctx: CliContext, args) -> CliResult:
    try:
        out = core.make_dashboard(*_place(ctx), args["with"] or (), ctx.services.policy.version())
    except (OSError, ValueError, TypeError, AttributeError) as err:
        return CliResult(f"Couldn't build the dashboard: {err}", 2)
    if not args["no_open"]:
        webbrowser.open(out.as_uri())
    return CliResult(f"Dashboard: {out}")


@plugin.cli_command("grrrds export", "Save this device's results, to view on another device's dashboard", arguments=(
    CliArgument("file", "Where to save it"),))
def export(ctx: CliContext, args) -> CliResult:
    return CliResult(core.export(*_place(ctx), str(args["file"]), ctx.services.policy.version()))


@plugin.cli_command("grrrds report", "Write a report you can send; sends nothing itself", arguments=(
    CliArgument("id", "The item's ID, from scan"),))
def report(ctx: CliContext, args) -> CliResult:
    text = core.write_report(core.scan(*_place(ctx)), str(args["id"]))
    return CliResult(text) if text else CliResult("No item with that ID.", 2)
