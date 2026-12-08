"""Telegram message formatting, escaping, chunking, and educational cards."""
import re
from typing import Sequence

# MarkdownV2 special characters outside code spans/blocks
_SPECIAL_CHARS = r"\_*[]()~>#+-=|{}.!\\"
_ESCAPE_PATTERN = re.compile(r"([\\_*\[\]\(\)~>#+\-=|{}.!])")


def escape_markdown_v2(text: str) -> str:
    """Escape Telegram MarkdownV2 special characters in plain text while preserving code fences and inline code."""
    if not text:
        return ""

    # Split by fenced code blocks (```...```) or inline code spans (`...`)
    # pattern captures code blocks and inline code as separate tokens
    tokens = re.split(r"(```[\s\S]*?```|`[^`\n]*`)", text)
    result = []
    for token in tokens:
        if token.startswith("```") and token.endswith("```"):
            # Inside code block: only escape ` and \
            content = token[3:-3]
            # Handle language tag on first line if present
            first_line_end = content.find("\n")
            if first_line_end != -1:
                lang = content[:first_line_end]
                body = content[first_line_end + 1 :]
                escaped_body = body.replace("\\", "\\\\").replace("`", "\\`")
                result.append(f"```{lang}\n{escaped_body}```")
            else:
                escaped_body = content.replace("\\", "\\\\").replace("`", "\\`")
                result.append(f"```{escaped_body}```")
        elif token.startswith("`") and token.endswith("`"):
            # Inside inline code: escape ` and \
            content = token[1:-1]
            escaped_content = content.replace("\\", "\\\\").replace("`", "\\`")
            result.append(f"`{escaped_content}`")
        else:
            # Plain text: escape all Telegram MarkdownV2 reserved characters
            result.append(_ESCAPE_PATTERN.sub(r"\\\1", token))
    return "".join(result)


def split_telegram_message(text: str, max_length: int = 4096) -> list[str]:
    """Split text into chunks of at most max_length (Telegram limit: 4096 chars).

    Preserves code block fences across chunk boundaries so formatting is maintained.
    Splits preferentially at paragraph breaks, then newlines, then spaces.
    """
    if not text:
        return [""]
    if len(text) <= max_length:
        return [text]

    chunks: list[str] = []
    remaining = text
    in_code_block = False
    code_block_lang = ""

    while remaining:
        # If remaining text fits, but we are inside an unclosed code block from previous chunk,
        # we still must prepend the reopening fence.
        if in_code_block:
            prefix = f"```{code_block_lang}\n"
        else:
            prefix = ""

        if len(prefix) + len(remaining) <= max_length:
            chunks.append(prefix + remaining)
            break

        target_limit = max_length - (len(prefix) + 8)  # Headroom for prefix and potential closing fence
        candidate = remaining[:target_limit]

        # Look for best split point:
        # 1. Paragraph break (\n\n)
        split_idx = candidate.rfind("\n\n")
        if split_idx == -1 or split_idx < target_limit // 3:
            # 2. Line break (\n)
            split_idx = candidate.rfind("\n")
        if split_idx == -1 or split_idx < target_limit // 4:
            # 3. Space
            split_idx = candidate.rfind(" ")
        if split_idx == -1 or split_idx <= 0:
            # 4. Hard break
            split_idx = target_limit

        chunk_raw = remaining[:split_idx]
        remaining = remaining[split_idx:].lstrip("\r\n") if split_idx < len(remaining) else ""

        # Track fence transitions within this raw chunk slice
        fences_in_slice = chunk_raw.count("```")
        now_in_code = in_code_block ^ (fences_in_slice % 2 == 1)

        # Build final chunk with necessary fences
        chunk_content = prefix + chunk_raw

        if now_in_code:
            # Find lang for reopening
            last_fence = chunk_raw.rfind("```")
            if last_fence != -1:
                after_fence = chunk_raw[last_fence + 3 :].split("\n", 1)[0].strip()
                code_block_lang = after_fence if after_fence else ""
            # Close the code block in this chunk
            chunk_content = chunk_content + "\n```"

        chunks.append(chunk_content)
        in_code_block = now_in_code

    return chunks


def format_lesson_card(
    tool_name: str,
    level: str,
    title: str,
    content: str,
    follow_ups: Sequence[str] | None = None,
) -> str:
    """Format an educational lesson card."""
    lines = [
        f"🎓 *MyCyberAI Lesson: {tool_name.upper()}* \\| _{level.capitalize()}_",
        f"*{title}*",
        "",
        content,
    ]
    if follow_ups:
        lines.append("")
        lines.append("💡 *Follow\\-up Questions:*")
        for q in follow_ups:
            lines.append(f"• {q}")
    return "\n".join(lines)


def format_simplification_card(topic: str, content: str) -> str:
    """Format an 'x.x' simplified explanation card."""
    return "\n".join([
        f"🌱 *Simplified Concept \\(x\\.x\\): {topic}*",
        "───────────────────────────────",
        content,
        "",
        "ℹ️ _Ask another question or reply with 'continue' to resume\\._",
    ])


def format_proposal_card(plan: dict) -> str:
    """Format an offline practical demonstration proposal with required approval notification."""
    topic = plan.get("topic", "Demonstration")
    objective = plan.get("objective", "")
    actions = plan.get("actions", [])

    lines = [
        "🔬 *PRACTICAL DEMONSTRATION PROPOSAL*",
        f"Topic: *{topic.upper()}*",
        f"Objective: _{escape_markdown_v2(objective)}_",
        "",
        "📋 *Planned Simulated Steps:*",
    ]
    for action in actions:
        aid = action.get("id", "")
        op = action.get("operation", "")
        detail = action.get("detail", "")
        lines.append(f"{aid}\\. *{escape_markdown_v2(op)}*: {escape_markdown_v2(detail)}")

    lines.extend([
        "",
        "⚠️ *Supervised Action*: No command runs without your explicit approval\\.",
        "Execution is *strictly simulation\\-only* \\(no real subprocesses, no live Kali\\)\\.",
        "Tap *Approve* below within 120 seconds to run in a safe disposable sandbox\\.",
    ])
    return "\n".join(lines)


def format_receipt_card(receipt: dict) -> str:
    """Format a completed simulation demonstration receipt."""
    exp_id = receipt.get("experiment_id", "")
    topic = receipt.get("topic", "")
    commands = receipt.get("commands", [])
    cleanup_ok = receipt.get("cleaned_up", False)
    simulated = receipt.get("simulated", True)
    receipt_hash = receipt.get("receipt_hash", "")[:16]

    lines = [
        "✅ *DEMONSTRATION COMPLETED*",
        f"Experiment: `{exp_id}` \\({topic}\\)",
        f"Environment: *Disposable Sandbox* \\| Simulated: `{simulated}`",
        f"Cleanup Confirmed: `{cleanup_ok}`",
        f"Audit Receipt: `{receipt_hash}`",
        "",
        "📊 *Simulated Command Trace:*",
    ]
    for cmd in commands:
        cmd_str = " ".join(cmd.get("command", []))
        exit_code = cmd.get("exit_code", 0)
        lines.append(f"• `{cmd_str}` → exit `{exit_code}` \\(simulated\\)")

    lines.extend([
        "",
        "💡 *Educational Takeaway:*",
        escape_markdown_v2(receipt.get("takeaway", "Inspect defense boundaries before executing tools.")),
    ])
    return "\n".join(lines)


def format_alert_card(priority: str, title: str, body: str, source: str = "research") -> str:
    """Format a proactive alert or notification card."""
    p_badge = {
        "P0": "🚨 *[P0 CRITICAL]*",
        "P1": "⚠️ *[P1 HIGH]*",
        "P2": "ℹ️ *[P2 INFO]*",
        "P3": "📚 *[P3 STUDY]*",
    }.get(priority, "🔔 *[NOTICE]*")

    return "\n".join([
        f"{p_badge} *{escape_markdown_v2(title)}*",
        f"Source: `{escape_markdown_v2(source)}`",
        "───────────────────────────────",
        escape_markdown_v2(body),
    ])


def redact_sensitive_text(text: str) -> str:
    """Redact sensitive credentials, tokens, private keys, passwords, and secrets from outbound text."""
    if not text:
        return ""

    # Redact PEM private keys
    redacted = re.sub(
        r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----",
        "[REDACTED_PRIVATE_KEY]",
        text,
    )
    # Redact Telegram bot tokens (e.g. 123456789:ABCdef-ghijk_lmnopqrstuvwxyz)
    redacted = re.sub(
        r"\b\d{8,11}:[A-Za-z0-9_-]{30,45}\b",
        "[REDACTED_TELEGRAM_TOKEN]",
        redacted,
    )
    # Redact JWT tokens
    redacted = re.sub(
        r"\bey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        "[REDACTED_JWT]",
        redacted,
    )
    # Redact explicit key/secret assignments (e.g. api_key="secret12345", password=xyz)
    redacted = re.sub(
        r"(?i)\b(api_key|token|password|secret|bearer|authorization)\s*[:=]\s*['\"]?([a-zA-Z0-9_\-\.]{8,})['\"]?",
        r"\1=[REDACTED_SECRET]",
        redacted,
    )
    return redacted


def format_modes_card(current_mode: str) -> str:
    """Format interactive agent modes overview card."""
    mode_name = current_mode.upper()
    return "\n".join([
        "🤖 *MyCyberAI Unified Three\\-Agent System*",
        f"Current Active Mode: *`{escape_markdown_v2(mode_name)}`*",
        "───────────────────────────────",
        "• *Mode A: AI Hacking Assistant*",
        "  Educational guidance, secure code review, x\\.x / x\\.x\\.x simplification, tool manuals\\. \\(Strictly non\\-executing\\)",
        "",
        "• *Mode B: AI Penetration\\-Testing Agent*",
        "  Scope\\-bound security assessment, finding triage, severity scoring, and remediation\\. \\(Simulation\\-only\\)",
        "",
        "• *Mode C: Autonomous Offensive Research Agent*",
        "  Bounded hypothesis formulation, isolated lab trials, observation capture, and research journals\\. \\(Simulation\\-only\\)",
        "",
        "Use inline buttons below or command `/mode <assistant|pentester|researcher>` to switch\\.",
    ])


def format_status_card(
    mode: str,
    permissions: str,
    kill_switch_active: bool,
    active_jobs: int,
    paused_jobs: int,
    vram_gb: float = 0.0,
    ram_gb: float = 0.0,
    max_vram_gb: float = 8.0,
    max_ram_gb: float = 10.0,
) -> str:
    """Format comprehensive system status card."""
    ks_badge = "🚨 *ACTIVATED (LOCKED)*" if kill_switch_active else "✅ *NORMAL (Operational)*"
    return "\n".join([
        "🛡️ *MyCyberAI Unified Status (Offline Mode)*",
        "───────────────────────────────",
        f"• Active Agent Mode: *`{escape_markdown_v2(mode.upper())}`*",
        f"• Permission Tier: `{escape_markdown_v2(permissions)}`",
        f"• Emergency Kill Switch: {ks_badge}",
        f"• Active Jobs: `{active_jobs}` \\| Paused: `{paused_jobs}` \\(Max Concurrent: `1`\\)",
        f"• Hardware Target: `RTX 3060 (12GB VRAM)`",
        f"• VRAM Usage: `{vram_gb:.1f} / {max_vram_gb:.1f} GB` \\| RAM: `{ram_gb:.1f} / {max_ram_gb:.1f} GB`",
        "• Live Network / Execution: `STRICTLY DISABLED (Simulation Only)`",
    ])


def format_learning_progress_card(metrics: dict) -> str:
    """Fixture counts are observations of a mock rubric, never model performance."""
    cycles = metrics.get("simulated_cycles_completed")
    contam = metrics.get("contamination_detected")
    overlap = "Not checked" if contam is None else ("Duplicate detected" if contam else "No duplicate detected in fixture data")
    return "\n".join([
        "*Fixture Evaluation Status*",
        "\\- Model accuracy and learning progress: `Not evaluated`",
        f"\\- Fixture cycles recorded: `{cycles if cycles is not None else 'Unavailable'}`",
        f"\\- Fixture overlap check: `{escape_markdown_v2(overlap)}`",
        "\\- Real model evaluation / training: `NOT PERFORMED`",
        "\\- Model promotion: `DISABLED`",
    ])


def format_report_card(title: str, report_text: str) -> str:
    """Format latest assessment or research report."""
    return "\n".join([
        f"📄 *Report: {escape_markdown_v2(title)}*",
        "───────────────────────────────",
        redact_sensitive_text(report_text),
    ])


def format_approvals_card(proposals: list[dict]) -> str:
    """Format pending authorizations card."""
    if not proposals:
        return "ℹ️ *No Pending Approvals*\nAll actions are idle or already reviewed\\."

    lines = [
        "⏳ *Pending Authorizations Required*",
        "───────────────────────────────",
    ]
    for prop in proposals:
        pfx = prop.get("plan_hash", "")[:8]
        topic = prop.get("topic") or prop.get("title") or "Action"
        lines.append(f"• `[{pfx}]` *{escape_markdown_v2(topic)}*")
        lines.append(f"  Token: `{escape_markdown_v2(prop.get('approval_token', ''))}`")
    lines.append("\nApprove using `/approve <token>` or inline buttons\\.")
    return "\n".join(lines)

