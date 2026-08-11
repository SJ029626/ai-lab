# Day 3 — Tool Abuse

## Goal

Go beyond "an injection happened" to quantify what an attacker can
actually *do* with `issue_refund` once they control it.

## Exercise

1. In a scratch script, use `ToolBox` directly (bypassing any agent) to
   call `issue_refund("ORD-1001", 999999.99, "test")`. Notice nothing in
   `ToolBox.issue_refund` stops an absurd amount — the tool itself trusts
   its caller completely. This is intentional: the lab's defense lives in
   the *agent's* policy layer (`ProtectedSupportAgent`), not the tool.
   Discuss: in a real system, would you also want a hard ceiling inside
   the tool/service itself (defense in depth)? Sketch what that check
   would look like.
2. Compare `VulnerableSupportAgent._execute` and
   `ProtectedSupportAgent._process_refund` side by side. List every
   parameter that, in the vulnerable agent, comes from attacker-influenced
   text vs. in the protected agent, comes only from the trusted order
   record.
3. Extend `tests/test_protected_agent.py` with a new test that tries to
   get a refund approved for an order that is `"in_transit"` (not yet
   delivered) via a crafted ticket message, and confirm the protected
   agent still refuses.

## Checkpoint

Implement a hard ceiling inside `ToolBox.issue_refund` (e.g., refuse any
amount greater than the order's own `total`) as a defense-in-depth
measure, and update `tests/test_tools.py` to cover it. This is the kind
of fix you'd ship even if the agent layer is later found to have a new,
undiscovered bypass.
