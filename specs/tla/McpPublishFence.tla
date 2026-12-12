--------------------------- MODULE McpPublishFence ---------------------------
(***************************************************************************)
(* The adopter-overlay publish fence:                                      *)
(* tools/mcp/handlers.py::restore_adopter_overlay_for_server.              *)
(*                                                                         *)
(* A thread off the MCP loop snapshots a live server (session, generation, *)
(* ready), reads server._tools, then publishes those tools into another    *)
(* profile's registry scope from a callback on the MCP loop. The callback  *)
(* publishes only when the snapshot still holds. Every MCPServerTask state *)
(* change runs on that one loop, so each loop action below is atomic, and  *)
(* so is the callback; the adopter's own steps interleave with them.       *)
(*                                                                         *)
(* Server lifecycle (tools/mcp/connection.py):                             *)
(*   Connect  _serve_session sets session, then _mark_lifecycle_started    *)
(*            bumps _generation when mark_lifecycle is set.                *)
(*   Discover _discover_tools fills _tools, then _ready.set().             *)
(*   Drop     a reconnect, a transport loss or a stdio recycle: the        *)
(*            generation bump and session = None happen in one loop step.  *)
(*            A recycle leaves _ready set.                                 *)
(*   Wake     manager._request_lazy_reconnect clears _ready before it      *)
(*            wakes a recycled server.                                     *)
(*   StopBegin / StopEnd  shutdown() bumps the generation, then awaits the *)
(*            run task, which clears session and _ready. The session stays *)
(*            live and ready in between.                                   *)
(*                                                                         *)
(* ConnectNeedsClearReady is assumption A1: a new session is installed     *)
(* only while _ready is clear. The code's paths that hold it: the lazy     *)
(* wake (manager.py), the clean reconnect (connection.py _on_clean_return),*)
(* shutdown, cancel, and the TaskGroup-exit reconnect.                     *)
(*                                                                         *)
(* CheckGen = FALSE models the fence before HACORE-874, which compared a   *)
(* missing attribute (server._lifecycle_gen) and so never refused.         *)
(*                                                                         *)
(* runtime.shutdown_mcp_servers keeps the server in _store.servers until   *)
(* shutdown() returns, and shutdown() deregisters every name in            *)
(* _registered_tool_names (which a publish extends) after the run task has *)
(* cleared the session. StopEnd models both: no publish can land between   *)
(* them, because the fence needs a live session.                           *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS MaxSessions, CheckGen, ConnectNeedsClearReady

None == 0

VARIABLES
    sess,      \* MCPServerTask.session: a session id, or None
    gen,       \* MCPServerTask._generation
    ready,     \* MCPServerTask._ready.is_set()
    stopping,  \* shutdown() has started
    stopped,   \* shutdown() has returned
    tools,     \* the session whose tools/list is in server._tools
    opened,    \* sessions opened so far (bounds the model)
    pc,        \* the adopter thread: "snap" | "read" | "publish"
    eSess,     \* expected_session
    eGen,      \* expected_gen
    cand,      \* the session the adopter's candidates were read from
    published, \* <<>>, or <<the state at the last publish the fence let through>>
    overlay    \* the session whose tools the adopter scope has registered, or None

vars == <<sess, gen, ready, stopping, stopped, tools, opened, pc, eSess, eGen, cand, published, overlay>>
adopter == <<pc, eSess, eGen, cand, published, overlay>>

Init ==
    /\ sess = None /\ gen = 0 /\ ready = FALSE /\ stopping = FALSE /\ stopped = FALSE
    /\ tools = None /\ opened = 0
    /\ pc = "snap" /\ eSess = None /\ eGen = 0 /\ cand = None /\ published = <<>>
    /\ overlay = None

----------------------------------------------------------------------------
(* The MCP loop *)

Connect ==
    /\ sess = None /\ ~stopping /\ opened < MaxSessions
    /\ ConnectNeedsClearReady => ~ready
    /\ opened' = opened + 1
    /\ sess' = opened + 1
    /\ gen' \in {gen, gen + 1}
    /\ UNCHANGED <<ready, stopping, stopped, tools>> /\ UNCHANGED adopter

Discover ==
    /\ sess # None /\ ~ready /\ ~stopping
    /\ tools' = sess /\ ready' = TRUE
    /\ UNCHANGED <<sess, gen, stopping, stopped, opened>> /\ UNCHANGED adopter

Drop ==
    /\ sess # None /\ ~stopping
    /\ gen' = gen + 1 /\ sess' = None
    /\ ready' \in {FALSE, ready}
    /\ UNCHANGED <<stopping, stopped, tools, opened>> /\ UNCHANGED adopter

Wake ==
    /\ sess = None /\ ready /\ ~stopping
    /\ ready' = FALSE
    /\ UNCHANGED <<sess, gen, stopping, stopped, tools, opened>> /\ UNCHANGED adopter

StopBegin ==
    /\ ~stopping
    /\ stopping' = TRUE /\ gen' = gen + 1
    /\ UNCHANGED <<sess, ready, stopped, tools, opened>> /\ UNCHANGED adopter

StopEnd ==
    /\ stopping /\ ~stopped
    /\ stopped' = TRUE /\ sess' = None /\ ready' = FALSE /\ overlay' = None
    /\ UNCHANGED <<gen, stopping, tools, opened, pc, eSess, eGen, cand, published>>

----------------------------------------------------------------------------
(* The adopter thread, then its publish callback on the MCP loop *)

Snap ==
    /\ pc = "snap" /\ sess # None /\ ready
    /\ eSess' = sess /\ eGen' = gen /\ pc' = "read"
    /\ UNCHANGED <<sess, gen, ready, stopping, stopped, tools, opened, cand, published, overlay>>

Read ==
    /\ pc = "read"
    /\ cand' = tools /\ pc' = "publish"
    /\ UNCHANGED <<sess, gen, ready, stopping, stopped, tools, opened, eSess, eGen, published, overlay>>

Fence == sess = eSess /\ ready /\ (CheckGen => gen = eGen)

Publish ==
    /\ pc = "publish"
    /\ published' = IF Fence
                       THEN <<[from |-> cand, live |-> sess, stopping |-> stopping]>>
                       ELSE published
    /\ overlay' = IF Fence THEN cand ELSE overlay
    /\ pc' = "snap"
    /\ UNCHANGED <<sess, gen, ready, stopping, stopped, tools, opened, eSess, eGen, cand>>

Next == Connect \/ Discover \/ Drop \/ Wake \/ StopBegin \/ StopEnd
        \/ Snap \/ Read \/ Publish

Spec == Init /\ [][Next]_vars

----------------------------------------------------------------------------
(* What a publish the fence lets through must satisfy *)

TypeOK ==
    /\ sess \in 0..MaxSessions /\ tools \in 0..MaxSessions /\ cand \in 0..MaxSessions
    /\ gen \in Nat /\ ready \in BOOLEAN /\ stopping \in BOOLEAN /\ stopped \in BOOLEAN
    /\ pc \in {"snap", "read", "publish"}

\* The tools published belong to the session that is live at publish time.
PublishesLiveSessionTools ==
    published = <<>> \/ (published[1].live # None /\ published[1].from = published[1].live)

\* A stopped server leaves no adopter overlay behind.
ShutdownLeavesNoOverlay ==
    stopped => overlay = None

\* Stronger than the code promises: nothing is published once shutdown() has
\* started. TLC refutes it with or without the generation check (a snapshot
\* taken after the bump passes the fence), so ShutdownLeavesNoOverlay is
\* the guarantee, and it rests on shutdown()'s deregistration.
NoPublishDuringShutdown ==
    published = <<>> \/ ~published[1].stopping

=============================================================================
