# TLA+ specs

Model-checked designs for the concurrent parts of Hermes. Each spec models one piece of code and
names it in its header. `<Spec>.cfg` is the code as it is, and TLC must find no error.

Each `<Spec>_<variant>.cfg` removes one guard or assumption. TLC must then refute the invariant named
in that file's `Expected:` line, which shows the guard is what holds the property. A guard whose
variant still passes is not load-bearing.

```bash
TLA2TOOLS_JAR=/path/to/tla2tools.jar just check-tla   # or: python scripts/tla_check.py --jar ...
```

The script needs Java 11+ and
[tla2tools.jar](https://github.com/tlaplus/tlaplus/releases), and every model checks in a few seconds.
CI does not run it. Re-run it when you change the code a spec names, and update the spec in the same
PR.

## `McpPublishFence.tla`

This spec covers `tools/mcp/handlers.py::restore_adopter_overlay_for_server`. That function publishes
a live MCP server's tools into another profile's registry scope from a thread off the MCP loop, and
the publish callback on the loop re-checks the snapshot it took.

| Model | Result |
|---|---|
| `McpPublishFence` | The published tools always come from the session that is live at publish time, and a stopped server leaves no overlay. |
| `_ready_kept_on_connect` | Fails without assumption A1: a new session is installed only while `_ready` is clear. Otherwise a snapshot taken between connect and discovery publishes the previous session's tools. The lazy wake, the clean reconnect, shutdown, cancel and the TaskGroup-exit reconnect all clear `_ready` first. |
| `_no_gen_check` | Still passes: the `_generation` comparison does not hold either property today. Every generation bump except `shutdown()`'s changes the session in the same loop step, so the session check already refuses those publishes. |
| `_shutdown_window` | Fails: a publish can land while `shutdown()` runs, with or without the generation check. A snapshot taken after the bump passes the fence. The publish is removed only because `shutdown()` deregisters every name in `_registered_tool_names`. |

## `McpReloadCoalesce.tla`

This spec covers the TUI gateway's `reload.mcp` local path (`tui_gateway/methods_tools.py`,
`server.py::_finish_reload`). Concurrent requests share one lock. A request that waits for the lock
can coalesce onto the reload that finished while it waited.

| Model | Result |
|---|---|
| `McpReloadCoalesce` | Every request returns with the servers on a config at least as new as the one it was issued against, and the reported `loaded_rev` was applied. A rev-less request (typed `/reload mcp`, Desktop, CLI) always gets a wake pass. |
| `_revless_coalesces` | Fails: a rev-less request asked for after an edit rode a reload that read the config before it. |
| `_revless_skips_wake` | Fails: that coalesced request never woke disconnected servers. |
| `_exhaustion` | Fails: when the config moved on every pass, the reload reported the last rev it read, newer than the one it applied. The config watcher records `loaded_rev` as loaded, so it would skip that config. |

The last three variants are the code before this spec. The fix makes only rev requests coalesce, and
reports no rev when the passes run out.

The spec assumes monotone config versions. An edit that restores an earlier config during a reload
(A, B, A) is not modelled, and neither is more than one profile scope.
