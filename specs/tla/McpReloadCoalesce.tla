-------------------------- MODULE McpReloadCoalesce --------------------------
(***************************************************************************)
(* The TUI gateway's reload.mcp, local path:                               *)
(* tui_gateway/methods_tools.py (reload.mcp handler, _do_full_reload) and  *)
(* tui_gateway/server.py (_finish_reload).                                 *)
(*                                                                         *)
(* Requests run on the pool, concurrently. One that wins the lock without  *)
(* waiting does a full reload. One that has to wait reads _mcp_reload_gen, *)
(* waits for the lock, and coalesces (it refreshes its live session and    *)
(* skips the reload) when another reload finished meanwhile and, if the    *)
(* request named a rev, the loaded rev equals it.                          *)
(*                                                                         *)
(* A full reload reads the config rev, then runs up to MaxPasses passes.   *)
(* Each pass reconciles the MCP servers with the config (and, for a        *)
(* request that named no rev, wakes disconnected servers), then reads the  *)
(* rev again and stops when it did not move. The handler publishes the     *)
(* loaded rev and bumps the generation. _finish_reload reports the loaded  *)
(* rev after the lock is released.                                         *)
(*                                                                         *)
(* Config edits are monotone versions: an edit that restores an earlier    *)
(* config (A, B, A) is not modelled. There is one profile scope, so the    *)
(* scope test in the coalescing condition is always true here.             *)
(*                                                                         *)
(* Requests that name a rev are the TUI config watcher (useConfigSync).    *)
(* Requests that name none are a typed /reload mcp, the Desktop reload and *)
(* the classic CLI.                                                        *)
(*                                                                         *)
(* RevlessCoalesces and ReportLastReadOnExhaustion are the code's behaviour*)
(* before this spec; FALSE models the fixes.                               *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Req, MaxEdits, MaxPasses, RevlessCoalesces, ReportLastReadOnExhaustion

NoRev == 0  \* config versions start at 1; 0 is "" (no rev, or unknown)

VARIABLES
    cfg,        \* the config version on disk
    applied,    \* the version the last reconcile pass read
    holder,     \* who holds _mcp_reload_lock, or 0
    rgen,       \* _mcp_reload_gen
    loadedRev,  \* _mcp_reload_loaded_rev
    st,         \* per request: its program counter
    manual,     \* per request: it named no rev
    reqRev,     \* per request: the rev it named
    issued,     \* per request: the config version when it was issued
    genBefore,  \* per request: gen_before
    loaded,     \* per request: the local `loaded` of _do_full_reload
    passes,     \* per request: passes run
    woken,      \* per request: a wake pass started after it was issued
    reported    \* per request: the loaded_rev _finish_reload returned

vars == <<cfg, applied, holder, rgen, loadedRev, st, manual, reqRev, issued,
          genBefore, loaded, passes, woken, reported>>

Init ==
    /\ cfg = 1 /\ applied = 1 /\ holder = 0 /\ rgen = 0 /\ loadedRev = NoRev
    /\ st = [r \in Req |-> "idle"] /\ manual = [r \in Req |-> FALSE]
    /\ reqRev = [r \in Req |-> NoRev] /\ issued = [r \in Req |-> 0]
    /\ genBefore = [r \in Req |-> 0] /\ loaded = [r \in Req |-> NoRev]
    /\ passes = [r \in Req |-> 0] /\ woken = [r \in Req |-> FALSE]
    /\ reported = [r \in Req |-> NoRev]

Edit ==
    /\ cfg < MaxEdits /\ cfg' = cfg + 1
    /\ UNCHANGED <<applied, holder, rgen, loadedRev, st, manual, reqRev, issued,
                   genBefore, loaded, passes, woken, reported>>

Goto(r, s) == st' = [st EXCEPT ![r] = s]

Issue(r) ==
    /\ st[r] = "idle"
    /\ \E m \in BOOLEAN :
         /\ manual' = [manual EXCEPT ![r] = m]
         /\ reqRev' = [reqRev EXCEPT ![r] = IF m THEN NoRev ELSE cfg]
    /\ issued' = [issued EXCEPT ![r] = cfg]
    /\ Goto(r, "try")
    /\ UNCHANGED <<cfg, applied, holder, rgen, loadedRev, genBefore, loaded, passes, woken, reported>>

\* _mcp_reload_lock.acquire(blocking=False)
Try(r) ==
    /\ st[r] = "try"
    /\ IF holder = 0
         THEN holder' = r /\ Goto(r, "start")
         ELSE UNCHANGED holder /\ Goto(r, "readgen")
    /\ UNCHANGED <<cfg, applied, rgen, loadedRev, manual, reqRev, issued, genBefore, loaded, passes, woken, reported>>

ReadGen(r) ==
    /\ st[r] = "readgen"
    /\ genBefore' = [genBefore EXCEPT ![r] = rgen]
    /\ Goto(r, "wait")
    /\ UNCHANGED <<cfg, applied, holder, rgen, loadedRev, manual, reqRev, issued, loaded, passes, woken, reported>>

Coalesces(r) ==
    /\ rgen > genBefore[r]
    /\ IF reqRev[r] = NoRev THEN RevlessCoalesces ELSE reqRev[r] = loadedRev

\* with _mcp_reload_lock: refresh the session if coalesced, else a full reload
Wait(r) ==
    /\ st[r] = "wait" /\ holder = 0
    /\ holder' = r
    /\ Goto(r, IF Coalesces(r) THEN "release" ELSE "start")
    /\ UNCHANGED <<cfg, applied, rgen, loadedRev, manual, reqRev, issued, genBefore, loaded, passes, woken, reported>>

Start(r) ==
    /\ st[r] = "start"
    /\ loaded' = [loaded EXCEPT ![r] = cfg]
    /\ passes' = [passes EXCEPT ![r] = 0]
    /\ Goto(r, "pass")
    /\ UNCHANGED <<cfg, applied, holder, rgen, loadedRev, manual, reqRev, issued, genBefore, woken, reported>>

\* retry + reconcile_mcp_servers_with_config (+ wake for a rev-less request)
Pass(r) ==
    /\ st[r] = "pass"
    /\ applied' = cfg
    /\ woken' = IF manual[r]
                  THEN [q \in Req |-> woken[q] \/ st[q] \notin {"idle", "done"}]
                  ELSE woken
    /\ Goto(r, "after")
    /\ UNCHANGED <<cfg, holder, rgen, loadedRev, manual, reqRev, issued, genBefore, loaded, passes, reported>>

\* after = _compute_mcp_rev(); break when it did not move, else loaded = after
After(r) ==
    /\ st[r] = "after"
    /\ passes' = [passes EXCEPT ![r] = @ + 1]
    /\ IF cfg = loaded[r]
         THEN UNCHANGED loaded /\ Goto(r, "commit")
         ELSE IF passes[r] + 1 < MaxPasses
                THEN loaded' = [loaded EXCEPT ![r] = cfg] /\ Goto(r, "pass")
                ELSE loaded' = [loaded EXCEPT ![r] =
                                  IF ReportLastReadOnExhaustion THEN cfg ELSE NoRev]
                     /\ Goto(r, "commit")
    /\ UNCHANGED <<cfg, applied, holder, rgen, loadedRev, manual, reqRev, issued, genBefore, woken, reported>>

Commit(r) ==
    /\ st[r] = "commit"
    /\ loadedRev' = loaded[r] /\ rgen' = rgen + 1
    /\ Goto(r, "release")
    /\ UNCHANGED <<cfg, applied, holder, manual, reqRev, issued, genBefore, loaded, passes, woken, reported>>

Release(r) ==
    /\ st[r] = "release" /\ holder = r
    /\ holder' = 0
    /\ Goto(r, "report")
    /\ UNCHANGED <<cfg, applied, rgen, loadedRev, manual, reqRev, issued, genBefore, loaded, passes, woken, reported>>

\* _finish_reload, after the lock is released
Report(r) ==
    /\ st[r] = "report"
    /\ reported' = [reported EXCEPT ![r] = loadedRev]
    /\ Goto(r, "done")
    /\ UNCHANGED <<cfg, applied, holder, rgen, loadedRev, manual, reqRev, issued, genBefore, loaded, passes, woken>>

Next == Edit \/ \E r \in Req :
            Issue(r) \/ Try(r) \/ ReadGen(r) \/ Wait(r) \/ Start(r) \/ Pass(r)
            \/ After(r) \/ Commit(r) \/ Release(r) \/ Report(r)

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------

TypeOK ==
    /\ cfg \in 1..MaxEdits /\ applied \in 1..MaxEdits /\ holder \in Req \cup {0}
    /\ loadedRev \in 0..MaxEdits

\* A request returns only once the servers reflect a config at least as new
\* as the one on disk when it was issued.
Fresh == \A r \in Req : st[r] = "done" => applied >= issued[r]

\* The rev a reload reports was applied: a client that records it as loaded
\* (useConfigSync's `accepted`) never skips a config the servers never saw.
ReportedRevApplied == \A r \in Req : st[r] = "done" => reported[r] <= applied

\* A typed /reload mcp wakes disconnected servers after the user asked.
ManualWakes == \A r \in Req : (st[r] = "done" /\ manual[r]) => woken[r]

=============================================================================
