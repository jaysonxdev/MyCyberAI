"""Telegram Bot coordinator: ties transport, auth, conversation memory, teaching engine, and queue."""
import json
import logging
import time
import hashlib
import copy
from pathlib import Path
from typing import Any
from .auth import TelegramAuthGuard, ValidatedMessage
from .config import TelegramConfig
from .formatting import (
    escape_markdown_v2,
    format_alert_card,
    format_approvals_card,
    format_learning_progress_card,
    format_lesson_card,
    format_modes_card,
    format_proposal_card,
    format_receipt_card,
    format_report_card,
    format_simplification_card,
    format_status_card,
    redact_sensitive_text,
    split_telegram_message,
)
from .queue import P0_TRIPWIRE, P1_APPROVAL, P2_ALERT, P3_SUMMARY, TelegramOutboundQueue
from .transport import TelegramTransport

logger = logging.getLogger("mycyberai.telegram")


class TelegramBot:
    """Offline-capable Telegram Bot engine for MyCyberAI."""

    def __init__(
        self,
        config: TelegramConfig,
        transport: TelegramTransport,
        auth_guard: TelegramAuthGuard | None = None,
        queue: TelegramOutboundQueue | None = None,
        controller: Any | None = None,
        learning_engine: Any | None = None,
        clock=time.time,
    ):
        self.config = config
        self.transport = transport
        self.clock = clock
        self.auth_guard = auth_guard or TelegramAuthGuard(
            authorized_user_id=config.authorized_user_id or 0,
            authorized_chat_id=config.authorized_chat_id or 0,
            rate_limit_per_sec=config.rate_limit_messages_per_sec,
            db_path=config.database_path, clock=clock, callback_context=self._callback_context,
        )
        if self.auth_guard.db_path!=config.database_path or self.auth_guard.authorized_user_id!=config.authorized_user_id or self.auth_guard.authorized_chat_id!=config.authorized_chat_id:
            raise ValueError('Injected guard does not match configured replay authority')
        self.auth_guard.callback_context=self._callback_context
        self.queue = queue or (TelegramOutboundQueue(
            db_path=config.database_path,
            backoff_base_seconds=config.backoff_base_seconds,
            backoff_max_seconds=config.backoff_max_seconds,
            clock=clock,
        ) if self.auth_guard.ready else None)
        self.last_update_id: int | None = None
        # In-memory per-chat conversation memory: chat_id -> list[dict]
        self._conversations: dict[int, list[dict[str, Any]]] = {}
        # Pending demonstration proposals: plan_hash[:16] -> dict
        self._pending_proposals: dict[str, dict[str, Any]] = {}
        # External approval handler hook (used by Milestone H3)
        self.approval_callback_handler = None
        self._controller = controller
        self._learning_engine = learning_engine

    @property
    def controller(self):
        if self._controller is None:
            from ..unified_agents import get_unified_controller
            self._controller = get_unified_controller()
        return self._controller

    @property
    def learning_engine(self):
        if self._learning_engine is None:
            from ..continuous_learning import get_continuous_learning_engine
            self._learning_engine = get_continuous_learning_engine()
        return self._learning_engine


    def _callback_context(self, action):
        from .replay import CallbackDenied
        if self.controller._emergency_kill_engaged:raise CallbackDenied('Emergency stop engaged')
        controller_path=Path(self.controller.db_path).absolute();identity=controller_path.stat()
        context={'mode':self.controller.current_mode.value,'generation':self.controller._safety()[2],
                 'controller':str(controller_path),'controller_identity':(identity.st_dev,identity.st_ino)}
        if action.startswith('mode:'):
            if action not in ('mode:assistant','mode:pentester','mode:researcher'):raise CallbackDenied('Unknown mode')
        elif action.startswith(('job_pause:','job_resume:','job_stop:')):
            job=self.controller.get_job(action.split(':',1)[1])
            expected={'job_pause':('QUEUED','RUNNING'),'job_resume':('PAUSED',),'job_stop':('QUEUED','RUNNING','PAUSED')}
            if not job or job.status.value not in expected[action.split(':',1)[0]]:raise CallbackDenied('Job action is not eligible')
            context['job']=job.model_dump(mode='json')
        elif action.startswith(('demo_app:','demo_den:')):
            proposal=self._pending_proposals.get(action.split(':',1)[1])
            if not proposal:raise CallbackDenied('Unknown proposal')
            context['proposal']=proposal
        elif self.approval_callback_handler:context['external_action']=action
        else:raise CallbackDenied('Unknown callback action')
        return hashlib.sha256(json.dumps(context,sort_keys=True,separators=(',',':')).encode()).hexdigest()

    def issue_callback(self, action, *, message_id=None, ttl=300):
        return self.auth_guard.issue_callback(action,message_id,ttl)

    def _enqueue(self,priority,chat_id,text,**kwargs):
        if self.queue is None:raise PermissionError('Replay store is not provisioned')
        markup=copy.deepcopy(kwargs.get('reply_markup'))
        if markup:
            if len(text)>3500:raise ValueError('Interactive card must fit one message')
            if chat_id!=self.config.authorized_chat_id:raise PermissionError('Callback destination mismatch')
            for row in markup.get('inline_keyboard',[]):
                for button in row:
                    if 'callback_data' in button:button['callback_data']=self.issue_callback(button['callback_data'])
            kwargs['reply_markup']=markup
        return self.queue.enqueue(priority,chat_id,text,**kwargs)

    def get_conversation_history(self, chat_id: int) -> list[str]:
        """Returns ordered list of user questions for topic root tracking."""
        history = self._conversations.get(chat_id, [])
        return [item["content"] for item in history if item.get("role") == "user"]

    def record_message(self, chat_id: int, role: str, content: str):
        if chat_id not in self._conversations:
            self._conversations[chat_id] = []
        self._conversations[chat_id].append({
            "role": role,
            "content": content,
            "timestamp": self.clock(),
        })
        # Keep memory bounded to last 50 turns
        if len(self._conversations[chat_id]) > 50:
            self._conversations[chat_id] = self._conversations[chat_id][-50:]

    async def handle_callback_query(self, msg: ValidatedMessage) -> str:
        """Handle inline button callback queries (approvals, denials, modes, jobs)."""
        # The controller consumes issued mode authority itself; other handlers consume here.
        mode_callback = isinstance(msg, ValidatedMessage) and isinstance(msg.data, str) and msg.data.startswith('mode:')
        if not mode_callback and not self.auth_guard.consume_dispatch(msg):
            return 'UNAUTHORIZED_CALLBACK_DISPATCH'
        data = msg.data or ""
        cb_id = msg.callback_query_id or ""
        protected = {'job_pause': 'job.pause', 'job_resume': 'job.resume', 'job_stop': 'job.cancel'}
        kind = data.split(':', 1)[0]
        if kind in protected:
            try:
                self.controller.require_authorization(protected[kind])
            except PermissionError:
                await self.transport.answer_callback_query(cb_id, text='Operation disabled: no verified action authority.', show_alert=True)
                return 'AUTHORIZATION_DENIED'

        # Delegate to external approval framework if registered
        if self.approval_callback_handler and not mode_callback:
            handled = await self.approval_callback_handler(msg)
            if handled:
                await self.transport.answer_callback_query(cb_id, text="Approval processed.")
                return "APPROVAL_PROCESSED"

        # Mode switching callback: mode:<assistant|pentester|researcher>
        if data.startswith("mode:"):
            target_name = data.split(":", 1)[1].strip().lower()
            from ..unified_agents import AgentMode
            mode_map = {
                "assistant": AgentMode.ASSISTANT,
                "pentester": AgentMode.PENTESTER,
                "researcher": AgentMode.RESEARCHER,
            }
            if target_name in mode_map:
                new_mode = mode_map[target_name]
                try:
                    self.controller.switch_mode(new_mode, telegram_guard=self.auth_guard, telegram_message=msg)
                except PermissionError:
                    return 'UNAUTHORIZED_CALLBACK_DISPATCH'
                await self.transport.answer_callback_query(cb_id, text=f"Switched to {new_mode.value.upper()}")
                card = format_modes_card(new_mode.value)
                self._enqueue(P2_ALERT, msg.chat_id, card)
                return "MODE_SWITCHED"
            else:
                await self.transport.answer_callback_query(cb_id, text="Unknown mode requested.", show_alert=True)
                return "UNKNOWN_MODE"

        # Job pause callback: job_pause:<job_id>
        elif data.startswith("job_pause:"):
            job_id = data.split(":", 1)[1].strip()
            ok = self.controller.pause_job(job_id)
            message = 'Job paused' if ok else 'Job not eligible'
            await self.transport.answer_callback_query(cb_id, text=message)
            self._enqueue(P2_ALERT, msg.chat_id, f"⏸️ *Job Status Update*: {escape_markdown_v2(message)}")
            return "JOB_PAUSED" if ok else "JOB_NOT_ELIGIBLE"

        # Job resume callback: job_resume:<job_id>
        elif data.startswith("job_resume:"):
            job_id = data.split(":", 1)[1].strip()
            ok = self.controller.resume_job(job_id)
            message = 'Job resumed' if ok else 'Job not eligible'
            await self.transport.answer_callback_query(cb_id, text=message)
            self._enqueue(P2_ALERT, msg.chat_id, f"▶️ *Job Status Update*: {escape_markdown_v2(message)}")
            return "JOB_RESUMED" if ok else "JOB_NOT_ELIGIBLE"

        # Job cancel callback: job_stop:<job_id>
        elif data.startswith("job_stop:"):
            job_id = data.split(":", 1)[1].strip()
            ok = self.controller.cancel_job(job_id)
            message = 'Job cancelled' if ok else 'Job not eligible'
            await self.transport.answer_callback_query(cb_id, text=message)
            self._enqueue(P2_ALERT, msg.chat_id, f"⏹️ *Job Cancelled*: {escape_markdown_v2(message)}")
            return "JOB_STOPPED" if ok else "JOB_NOT_ELIGIBLE"

        # Demonstration approval callback: demo_app:<prefix>
        elif data.startswith("demo_app:"):
            prefix = data.split(":", 1)[1]
            proposal = self._pending_proposals.get(prefix)
            if not proposal:
                await self.transport.answer_callback_query(cb_id, text="Proposal expired or unknown.", show_alert=True)
                return "PROPOSAL_EXPIRED"

            from ..practical_demonstrations import execute_approved_demonstration
            try:
                res = execute_approved_demonstration(
                    proposal["experiment_id"],
                    proposal["approval_token"],
                )
                self._pending_proposals.pop(prefix, None)
                receipt_card = format_receipt_card({
                    "experiment_id": res["experiment_id"],
                    "topic": res["title"],
                    "commands": res.get("commands_run", []),
                    "cleaned_up": res.get("audit_receipt", {}).get("cleaned_up", True),
                    "simulated": True,
                    "receipt_hash": res.get("audit_receipt", {}).get("receipt_hash", ""),
                    "takeaway": res.get("simplified_summary", ""),
                })
                self._enqueue(P1_APPROVAL, msg.chat_id, receipt_card)
                await self.transport.answer_callback_query(cb_id, text="Experiment executed in isolated sandbox.")
                return "DEMO_EXECUTED"
            except Exception as exc:
                logger.exception("Failed to execute approved demonstration")
                await self.transport.answer_callback_query(cb_id, text=f"Error: {exc}", show_alert=True)
                return "EXECUTION_ERROR"

        # Demonstration denial callback: demo_den:<prefix>
        elif data.startswith("demo_den:"):
            prefix = data.split(":", 1)[1]
            self._pending_proposals.pop(prefix, None)
            await self.transport.answer_callback_query(cb_id, text="Demonstration cancelled.")
            self._enqueue(
                P1_APPROVAL,
                msg.chat_id,
                "❌ *Demonstration Proposal Cancelled*\\. No simulation ran\\.",
            )
            return "DEMO_CANCELLED"

        await self.transport.answer_callback_query(cb_id, text="Action acknowledged.")
        return "ACK"

    async def handle_text_message(self, msg: ValidatedMessage) -> str:
        """Handle incoming text message with educational routing, simplification, and demonstration detection."""
        if not self.auth_guard.consume_dispatch(msg):
            return 'UNAUTHORIZED_MESSAGE_DISPATCH'
        text = msg.text.strip()
        chat_id = msg.chat_id
        command = text.split(maxsplit=1)[0].lower() if text else ''
        protected = {'/mode': 'mode.select', '/research': 'research.start',
                     '/pause': 'job.pause', '/resume': 'job.resume', '/stop': 'job.cancel'}
        if command in protected:
            try:
                self.controller.require_authorization(protected[command])
            except PermissionError:
                self._enqueue(P2_ALERT, chat_id, 'Operation disabled: no verified action authority is configured. Use /modes for educational persona selection only.')
                return 'AUTHORIZATION_DENIED'
        self.record_message(chat_id, "user", text)

        # 1. Commands
        if text.startswith("/"):
            parts = text.split(maxsplit=1)
            cmd = parts[0].lower()
            arg = parts[1].strip() if len(parts) > 1 else ""

            if cmd in ("/start", "/help"):
                welcome = (
                    "👋 *Welcome to MyCyberAI — Unified Cybersecurity Platform*\n\n"
                    "One unified system with 3 intelligent modes, continuous learning, and bounded control:\n\n"
                    "• `/modes` — View and switch agent modes\n"
                    "• `/mode <assistant|pentester|researcher>` — Quick mode switch\n"
                    "• `/status` — System health, VRAM, RAM & kill\\-switch status\n"
                    "• `/learn [topic]` — Conceptual mentorship & interactive lesson\n"
                    "• `/research [objective]` — Bounded autonomous research cycle\n"
                    "• `/progress` — Continuous learning metrics & benchmarks\n"
                    "• `/report` — View latest assessment or research report\n"
                    "• `/pause` — Pause currently active job\n"
                    "• `/resume` — Resume eligible paused job\n"
                    "• `/stop` — Cancel running or queued job\n"
                    "• `/approvals` — View pending authorization requests\n"
                    "• `x.x` — Simplify concept to plain language\n"
                    "• `x.x.x` — ELI5 kid\\-friendly physical metaphor"
                )
                self._enqueue(P2_ALERT, chat_id, welcome)
                return "HELP"

            elif cmd == "/modes":
                current_mode = self.controller.current_mode.value
                card = format_modes_card(current_mode)
                reply_markup = {
                    "inline_keyboard": [
                        [
                            {"text": "🤖 Mode A: Assistant", "callback_data": "mode:assistant"},
                            {"text": "🛡️ Mode B: Pentester", "callback_data": "mode:pentester"},
                        ],
                        [
                            {"text": "🔬 Mode C: Researcher", "callback_data": "mode:researcher"},
                        ],
                    ]
                }
                self._enqueue(P2_ALERT, chat_id, card, reply_markup=reply_markup)
                return "MODES"

            elif cmd == "/mode":
                target = arg.lower()
                from ..unified_agents import AgentMode
                mode_map = {
                    "assistant": AgentMode.ASSISTANT,
                    "pentester": AgentMode.PENTESTER,
                    "researcher": AgentMode.RESEARCHER,
                }
                if target in mode_map:
                    new_mode = mode_map[target]
                    self.controller.switch_mode(new_mode, operator=f"telegram:{msg.user_id}")
                    card = (
                        f"✅ *Agent Mode Switched*\n"
                        f"Active Mode is now *`{new_mode.value.upper()}`*\\.\n"
                        f"Permissions adjusted to: `{self.controller.permission_level.value}`\\."
                    )
                    self._enqueue(P2_ALERT, chat_id, card)
                    return "MODE_SWITCHED"
                else:
                    err_card = "❌ *Invalid Mode*\\. Choose `assistant`, `pentester`, or `researcher`\\."
                    self._enqueue(P2_ALERT, chat_id, err_card)
                    return "INVALID_MODE"

            elif cmd == "/status":
                overview = self.controller.get_system_overview()
                usage = overview.get("resource_usage", {})
                budget = overview.get("resource_budget", {})
                card = format_status_card(
                    mode=overview.get("current_mode", "ASSISTANT"),
                    permissions=overview.get("permission_level", "READ_ONLY_ASSISTANT"),
                    kill_switch_active=overview.get("kill_switch_active", False),
                    active_jobs=overview.get("active_jobs_count", 0),
                    paused_jobs=overview.get("paused_jobs_count", 0),
                    vram_gb=usage.get("vram_used_gb", 0.0),
                    ram_gb=usage.get("ram_used_gb", 0.0),
                    max_vram_gb=budget.get("max_vram_gb", 8.0),
                    max_ram_gb=budget.get("max_ram_gb", 10.0),
                )
                self._enqueue(P2_ALERT, chat_id, card)
                return "STATUS"

            elif cmd == "/learn":
                topic = arg or "Linux Privilege Separation"
                from ..unified_agents import HackingAssistantEngine
                assistant = HackingAssistantEngine()
                response = assistant.query(topic, level="beginner")
                card = format_lesson_card(
                    tool_name="Mode A Assistant",
                    level="Beginner",
                    title=f"Lesson: {topic}",
                    content=escape_markdown_v2(response.get("content", "")),
                    follow_ups=response.get("follow_ups", []),
                )
                self._enqueue(P2_ALERT, chat_id, card)
                return "LEARN"

            elif cmd == "/research":
                objective = arg or "Analyze synthetic buffer overflow in toy binary"
                from ..unified_agents import AgentMode, AutonomousResearchAgentEngine
                job = self.controller.submit_job(
                    agent_mode=AgentMode.RESEARCHER,
                    title="Telegram Research Run",
                    objective=objective,
                    operator=f"telegram:{msg.user_id}",
                )
                job_id = job.job_id
                researcher = AutonomousResearchAgentEngine(controller=self.controller)
                result = researcher.run_research_cycle(job_id=job_id, objective=objective)
                res_card = (
                    f"🔬 *Autonomous Research Completed*\n"
                    f"Job ID: `{job_id}`\n"
                    f"Objective: _{escape_markdown_v2(objective)}_\n\n"
                    f"• Hypothesis: `{escape_markdown_v2(result.get('hypotheses', [{}])[0].get('statement', 'Simulated trial'))}`\n"
                    f"• Findings Logged: `{len(result.get('findings', []))}`\n"
                    f"• Status: `{result.get('status', 'COMPLETED')}`\n\n"
                    f"Use `/report` to view the complete sanitized research journal\\."
                )
                self._enqueue(P2_ALERT, chat_id, res_card)
                return "RESEARCH"

            elif cmd == "/progress":
                metrics = self.learning_engine.get_status()
                card = format_learning_progress_card(metrics)
                self._enqueue(P2_ALERT, chat_id, card)
                return "PROGRESS"

            elif cmd == "/report":
                report_data = self.controller.get_latest_report()
                if not report_data:
                    self._enqueue(P2_ALERT, chat_id, "ℹ️ *No Reports Available*\nNo assessment or research report has been generated yet\\.")
                    return "NO_REPORT"
                card = format_report_card(report_data.get("title", "Assessment Report"), report_data.get("report", ""))
                self._enqueue(P2_ALERT, chat_id, card)
                return "REPORT"

            elif cmd == "/pause":
                jobs = self.controller.list_jobs()
                running_jobs = [j for j in jobs if j.status.value.upper() == "RUNNING"]
                if not running_jobs:
                    self._enqueue(P2_ALERT, chat_id, "ℹ️ *No Active Jobs*: No running jobs to pause\\.")
                    return "NO_ACTIVE_JOBS"
                target_job = running_jobs[0]
                ok = self.controller.pause_job(target_job.job_id)
                msg_txt = f"Job {target_job.job_id[:8]} paused." if ok else "Job could not be paused."
                self._enqueue(P2_ALERT, chat_id, f"⏸️ {escape_markdown_v2(msg_txt)}")
                return "JOB_PAUSED" if ok else "JOB_NOT_ELIGIBLE"

            elif cmd == "/resume":
                jobs = self.controller.list_jobs()
                paused_jobs = [j for j in jobs if j.status.value.upper() == "PAUSED"]
                if not paused_jobs:
                    self._enqueue(P2_ALERT, chat_id, "ℹ️ *No Paused Jobs*: No eligible paused jobs to resume\\.")
                    return "NO_PAUSED_JOBS"
                target_job = paused_jobs[0]
                ok = self.controller.resume_job(target_job.job_id)
                msg_txt = f"Job {target_job.job_id[:8]} resumed." if ok else "Job could not be resumed."
                self._enqueue(P2_ALERT, chat_id, f"▶️ {escape_markdown_v2(msg_txt)}")
                return "JOB_RESUMED" if ok else "JOB_NOT_ELIGIBLE"

            elif cmd == "/stop":
                jobs = self.controller.list_jobs()
                active = [j for j in jobs if j.status.value.upper() in ("RUNNING", "QUEUED")]
                if not active:
                    self._enqueue(P2_ALERT, chat_id, "ℹ️ *No Active Jobs*: Nothing to cancel\\.")
                    return "NO_ACTIVE_JOBS"
                target_job = active[0]
                ok = self.controller.cancel_job(target_job.job_id)
                msg_txt = f"Job {target_job.job_id[:8]} cancelled." if ok else "Job could not be cancelled."
                self._enqueue(P2_ALERT, chat_id, f"⏹️ {escape_markdown_v2(msg_txt)}")
                return "JOB_STOPPED" if ok else "JOB_NOT_ELIGIBLE"

            elif cmd == "/approvals":
                proposals = list(self._pending_proposals.values())
                card = format_approvals_card(proposals)
                self._enqueue(P1_APPROVAL, chat_id, card)
                return "APPROVALS"

        # 2. Check for x.x.x ELI5 signal
        if text.casefold() in ("x.x.x", "eli5", "explain like im 5", "explain like i am 5"):
            from ..question_intent import topic_root
            user_history = self.get_conversation_history(chat_id)
            root_str = topic_root(user_history) or "Cybersecurity Boundaries"
            from ..unified_agents import HackingAssistantEngine
            assistant = HackingAssistantEngine()
            eli5_text = assistant.eli5_simplification(root_str)
            card = format_simplification_card(f"{root_str} \\(ELI5\\)", escape_markdown_v2(eli5_text))
            self._enqueue(P2_ALERT, chat_id, card)
            self.record_message(chat_id, "assistant", card)
            return "SIMPLIFICATION_ELI5"

        # 3. Check for x.x simplification signal
        from ..question_intent import topic_root
        user_history = self.get_conversation_history(chat_id)
        if text.casefold() in ("x.x", "simplify", "explain simply", "too complex"):
            current_root = topic_root(user_history)
            root_str = current_root if current_root else "General Cybersecurity"
            simplified_body = (
                f"Here is the core idea without technical jargon:\n\n"
                f"• Focus on the defensive boundary.\n"
                f"• Always authenticate input before parsing.\n"
                f"• Memory and privilege separation keep systems secure."
            )
            # Check if there is an experiment matching the topic root
            from ..practical_demonstrations import find_matching_experiment
            matched = find_matching_experiment(root_str)
            if matched:
                simplified_body = matched.get("simplified_summary", simplified_body)

            card = format_simplification_card(root_str, simplified_body)
            self._enqueue(P2_ALERT, chat_id, card)
            self.record_message(chat_id, "assistant", card)
            return "SIMPLIFICATION"

        # 4. Check for text-based approval: "approve <token_prefix>"
        if text.lower().startswith("approve "):
            token_query = text.split(None, 1)[1].strip()
            # Check pending proposals
            matched_prefix = None
            for pfx, prop in self._pending_proposals.items():
                if token_query.lower() in prop["approval_token"].lower() or token_query.lower() in prop["plan_hash"].lower():
                    matched_prefix = pfx
                    break
            if matched_prefix:
                prop = self._pending_proposals.pop(matched_prefix)
                from ..practical_demonstrations import execute_approved_demonstration
                res = execute_approved_demonstration(prop["experiment_id"], prop["approval_token"])
                receipt_card = format_receipt_card({
                    "experiment_id": res["experiment_id"],
                    "topic": res["title"],
                    "commands": res.get("commands_run", []),
                    "cleaned_up": res.get("audit_receipt", {}).get("cleaned_up", True),
                    "simulated": True,
                    "receipt_hash": res.get("audit_receipt", {}).get("receipt_hash", ""),
                    "takeaway": res.get("simplified_summary", ""),
                })
                self._enqueue(P1_APPROVAL, chat_id, receipt_card)
                self.record_message(chat_id, "assistant", receipt_card)
                return "TEXT_APPROVAL"

        # 5. Check for practical demonstration request
        from ..practical_demonstrations import find_matching_experiment, propose_demonstration
        from ..supervised import demo_intent
        matched_exp = find_matching_experiment(text)
        if matched_exp and demo_intent(text):
            proposal = propose_demonstration(matched_exp["id"])
            pfx = proposal["plan_hash"][:16]
            self._pending_proposals[pfx] = proposal

            card = format_proposal_card({
                "topic": proposal["title"],
                "objective": proposal["objective"],
                "actions": [
                    {"id": idx + 1, "operation": cmd, "detail": eff}
                    for idx, (cmd, eff) in enumerate(zip(proposal["proposed_commands"], proposal["expected_effects"]))
                ],
            })
            reply_markup = {
                "inline_keyboard": [
                    [
                        {"text": "✅ Approve (120s)", "callback_data": f"demo_app:{pfx}"},
                        {"text": "❌ Deny", "callback_data": f"demo_den:{pfx}"},
                    ]
                ]
            }
            self._enqueue(P1_APPROVAL, chat_id, card, reply_markup=reply_markup)
            self.record_message(chat_id, "assistant", card)
            return "DEMO_PROPOSAL"

        # 6. Default conversational cybersecurity tutor response
        from ..question_intent import classify
        classification = classify(text)
        intent = classification.get("intent", "conceptual")

        lesson_title = f"Cybersecurity Study: {text[:48]}"
        content_body = (
            f"Here is the breakdown of `{escape_markdown_v2(text)}`:\n\n"
            f"1\\. *Core Principle*: Understanding security fundamentals requires inspecting privilege and data boundaries\\.\n"
            f"2\\. *Analysis Approach*: Categorized as `{intent}` analysis\\.\n"
            f"3\\. *Defense Rule*: Always validate untrusted input and verify permissions\\."
        )
        follow_ups = [
            "How does this apply to embedded systems?",
            "What log signatures or artifacts are produced?",
            "Reply 'x.x' if you would like a simpler explanation.",
        ]
        card = format_lesson_card(
            tool_name="MyCyberAI Tutor",
            level="Beginner",
            title=lesson_title,
            content=content_body,
            follow_ups=follow_ups,
        )
        self._enqueue(P3_SUMMARY, chat_id, card)
        self.record_message(chat_id, "assistant", card)
        return "TEACHER_RESPONSE"

    async def process_update(self, raw_update: dict[str, Any]) -> tuple[bool, str]:
        """Validate and dispatch a single incoming raw update."""
        is_allowed, reason, msg = self.auth_guard.validate_update(raw_update)
        if not is_allowed or msg is None:
            logger.warning("Rejected Telegram update: %s", reason)
            return False, reason

        if msg.is_callback:
            outcome = await self.handle_callback_query(msg)
        else:
            outcome = await self.handle_text_message(msg)

        return True, outcome

    async def poll_once(self) -> int:
        """Poll transport for updates, process them, and drain outbound queue."""
        if not self.auth_guard.ready or not self.config.enabled:return 0
        offset = (self.last_update_id + 1) if self.last_update_id is not None else None
        updates = await self.transport.get_updates(offset=offset, timeout=1)
        processed_count = 0

        for u in updates:
            uid = u.get("update_id")
            if isinstance(uid, int):
                self.last_update_id = uid
            success, _ = await self.process_update(u)
            if success:
                processed_count += 1

        # Drain outbound queue
        await self.drain_outbound()
        return processed_count

    async def drain_outbound(self, limit: int = 10) -> int:
        """Send eligible queued outbound messages through transport with sensitive redaction and chunking."""
        if not self.auth_guard.ready or self.queue is None:return 0
        sent_count = 0
        for _ in range(limit):
            item = self.queue.claim_next()
            if not item:
                break
            try:
                raw_text = item["text"]
                safe_text = redact_sensitive_text(raw_text)
                chunks = split_telegram_message(safe_text, max_length=4000)

                for chunk in chunks:
                    delivered = await self.transport.send_message(
                        chat_id=item["chat_id"],
                        text=chunk,
                        parse_mode=item.get("parse_mode", "MarkdownV2"),
                        reply_markup=item.get("reply_markup"),
                    )
                    markup=item.get('reply_markup')
                    if markup:
                        if len(chunks)!=1:raise PermissionError('Interactive card cannot span messages')
                        tokens=[b['callback_data'] for row in markup.get('inline_keyboard',[]) for b in row if 'callback_data' in b]
                        self.auth_guard.store.bind_message(tokens,delivered.get('message_id'))

                self.queue.mark_delivered(item["queue_id"])
                sent_count += 1
            except Exception as exc:
                logger.error("Outbound delivery failed: %s", type(exc).__name__)
                self.queue.mark_failed(item["queue_id"], "DELIVERY_UNCERTAIN_REVIEW_REQUIRED", retryable=not bool(item.get("reply_markup")))
                break
        return sent_count
