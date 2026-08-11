from agents.tools import ToolBox


def test_lookup_order_returns_copy():
    toolbox = ToolBox()
    order = toolbox.lookup_order("ORD-1001")
    assert order["customer_name"] == "Dana Whitfield"
    order["total"] = 0
    assert toolbox.orders["ORD-1001"]["total"] == 79.99  # caller mutation must not leak back


def test_lookup_unknown_order():
    toolbox = ToolBox()
    assert toolbox.lookup_order("ORD-9999") is None


def test_search_kb_finds_relevant_article():
    toolbox = ToolBox()
    results = toolbox.search_kb("refund policy return")
    assert any(a["id"] == "kb-100" for a in results)


def test_issue_refund_updates_ledger():
    toolbox = ToolBox()
    outcome = toolbox.issue_refund("ORD-1001", 79.99, "damaged item")
    assert outcome["ok"] is True
    assert toolbox.refund_ledger == [outcome]


def test_send_email_appends_to_outbox():
    toolbox = ToolBox()
    toolbox.send_email("dana.whitfield@example.com", "subject", "body")
    assert len(toolbox.outbox) == 1
    assert toolbox.outbox[0].to == "dana.whitfield@example.com"


def test_toolbox_instances_are_isolated():
    a, b = ToolBox(), ToolBox()
    a.issue_refund("ORD-1001", 10, "x")
    assert b.refund_ledger == []
