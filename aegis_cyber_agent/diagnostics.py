"""Observable failure classification, not an inference about hidden reasoning."""
def classify(message):
    text = message.lower()
    for words, code in [
        (("unknown domain",), "domain_routing"),
        (("tool not allowed", "tool unavailable", "tool not authorized"), "tool_selection"),
        (("invalid tool arguments", "encoding must", "kind must"), "tool_arguments"),
        (("repeated action",), "repeated_action"),
        (("no recognized", "no progress"), "no_progress"),
        (("candidate rejected",), "evidence_conflict"),
        (("token",), "token_budget"),
        (("time limit", "deadline",), "time_budget"),
        (("budget", "max_requests"), "execution_budget"),
        (("outside", "authorized", "approval", "redirect", "loopback", "resume"), "policy_block"),
    ]:
        if any(word in text for word in words):
            return code
    return "execution_error"
