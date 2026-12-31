"""Render evidence-linked review, control plan and draft decision records."""

from collections import Counter

from .review import CONTROL_CHECKS


def citations(row):
    return ", ".join(f"`{ref}`" for ref in row["evidence_ids"])


def summary(view, changes, gaps):
    boundaries = Counter(row["relation"] for row in view["boundaries"])
    threats = Counter(row["status"] for row in view["threats"])
    lines = [
        "# Secure Architecture review", "", f"Design `{view['model']['system']}`.",
        f"Reviewed {len(view['model']['components'])} components and {len(view['boundaries'])} declared flows.",
        f"Flow scope includes {boundaries['crossing']} trust crossings and {boundaries['unknown']} unresolved boundaries.",
        f"Control review found {threats['open']} open, {threats['unresolved']} unresolved and "
        f"{threats['addressed-in-design']} addressed in design.",
        "", "## Design decisions to confirm", "",
    ]
    if not view["decisions"]:
        lines.append("The supported checks recorded zero additional decisions.")
    for row in view["decisions"]:
        lines.append(f"- `{row['entity_id']}` · {row['next_step']} Evidence {citations(row)}.")
    if view["trace"]:
        lines += ["", "## Protocol requirements", "", "| Requirement | Transition | Control status |",
                  "|---|---|---|"]
        for row in view["trace"]:
            transition = f"`{row['transition_id']}` ({row['transition_scope']})" if row["transition_id"] else "System"
            lines.append(f"| `{row['requirement_id']}` | {transition} | `{row['status']}` |")
    if changes is not None:
        lines += ["", "## Design diff", ""]
        for label, count in sorted(Counter(row["status"] for row in changes).items()):
            lines.append(f"- {label.capitalize()} {count} records.")
        if not changes:
            lines.append("The compared records are identical.")
        for row in changes:
            if row["tags"]:
                tags = ", ".join(f"`{tag}`" for tag in row["tags"])
                lines.append(f"- `{row['collection']}/{row['entity_id']}` · {tags}. Evidence {citations(row)}.")
    lines += ["", "See [control plan](control-plan.md) and [draft architecture decisions](adr-drafts.md).",
              "", "## Coverage", "", *[f"- {gap}" for gap in gaps]]
    return "\n".join(lines) + "\n"


def plans(view):
    plan = ["# Control plan", "", "Each status describes the declared design. Verification criteria need an owner.",
            "", "| Scope | Rule | Status | Priority | Suggested review owner |",
            "|---|---|---|---|---|"]
    adr = ["# Draft architecture decisions", "", "These drafts record open decisions for design review."]
    detailed = ["", "## Control options and acceptance criteria"]
    for row in sorted(view["threats"], key=lambda v: (v["status"] == "addressed-in-design",
                                                    v["priority"] != "high", v["entity_id"], v["rule"])):
        title = f"`{row['entity_id']}` · {row['rule']}"
        owner = f"`{row['review_owner']}`" if row["review_owner"] else "Unassigned"
        plan.append(f"| `{row['scope']}/{row['entity_id']}` | {row['rule']} | {row['status']} | "
                    f"{row['priority']} | {owner} |")
        controls = [f"- `{kind}`. {CONTROL_CHECKS[kind]}" for kind in row["control_options"]]
        details = [row["scenario"], "", *controls, "", f"Evidence {citations(row)}."]
        detailed += ["", f"### {title}", "", *details]
        if row["status"] != "addressed-in-design":
            adr += ["", f"## {title}", "", *details, "",
                    f"Review owner {owner}. Record the selected control, trade-offs and verification evidence."]
    if not view["threats"]:
        plan = ["# Control plan", "", "The supplied design produced zero flow or privileged-transition scenarios."]
    else:
        plan.extend(detailed)
    if view["trace"]:
        plan += ["", "## Protocol requirement criteria"]
        for row in view["trace"]:
            kind = row["control_kind"]
            line = (f"- `{row['requirement_id']}` · {row['status']}. {CONTROL_CHECKS[kind]} "
                    f"Evidence {citations(row)}.")
            plan += ["", line]
            if row["status"] != "addressed-in-design":
                adr += ["", f"## `{row['requirement_id']}` · protocol requirement", "", line]
    if len(adr) == 3:
        adr.extend(["", "The selected checks produced zero draft control decisions."])
    return {"control-plan.md": "\n".join(plan) + "\n", "adr-drafts.md": "\n".join(adr) + "\n"}
