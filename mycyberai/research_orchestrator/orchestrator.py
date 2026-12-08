"""Bounded offline research. A review stamp never authorizes publication or execution."""
from .models import JobStatus, HumanReviewStatus
from .queue import ResearchJobQueue
from .agents import ResearchPlannerAgent, EvidenceExtractorAgent, ContradictionDetectorAgent, TechnicalAnalystAgent, ReportDrafterAgent, IndependentValidatorAgent

class ResearchOrchestrator:

    def __init__(self, queue=None):
        self.queue = queue or ResearchJobQueue()
        self.queue.bind_owner()
        self.planner = ResearchPlannerAgent()
        self.extractor = EvidenceExtractorAgent()
        self.contradiction_detector = ContradictionDetectorAgent()
        self.analyst = TechnicalAnalystAgent()
        self.drafter = ReportDrafterAgent()
        self.validator = IndependentValidatorAgent()

    def submit_and_execute(self, research_question, max_sources=5):
        if not 1 <= max_sources <= 10:
            raise ValueError('Source budget must be 1..10')
        job, is_new = self.queue.submit_job(research_question)
        if not is_new:
            return job
        return self.execute_job(job.job_id, max_sources)

    def execute_job(self, job_id, max_sources=5):
        if not 1 <= max_sources <= 10:
            raise ValueError('Source budget must be 1..10')
        token = self.queue.claim(job_id)
        if not token:
            return self.queue.get_job(job_id)
        try:
            job = self.queue.get_job(job_id)
            plan = self.planner.plan(job.research_question, max_sources=max_sources)
            if not self.queue.guard(job_id, token) or not self.queue.save_plan(job_id, plan, token):
                return self.queue.get_job(job_id)
            if not self.queue.guard(job_id, token):
                return self.queue.get_job(job_id)
            evidence = self.extractor.extract(plan)
            if not self.queue.save_evidence(job_id, evidence, token):
                return self.queue.get_job(job_id)
            conflicts = self.contradiction_detector.detect(list(evidence.values()))
            if not self.queue.guard(job_id, token):
                return self.queue.get_job(job_id)
            findings = self.analyst.analyze(plan.research_question, list(evidence.values()))
            if not self.queue.guard(job_id, token):
                return self.queue.get_job(job_id)
            draft = self.drafter.draft(job_id, plan.research_question, findings, list(evidence.values()), conflicts)
            if not self.queue.guard(job_id, token):
                return self.queue.get_job(job_id)
            validated = self.validator.validate(draft, evidence)
            self.queue.save_report(job_id, validated, token)
        except Exception as error:
            self.queue.fail(job_id, token, error)
        return self.queue.get_job(job_id)

    def pause_job(self, job_id):
        self.queue.update_job_status(job_id, JobStatus.PAUSED)
        return self.queue.get_job(job_id)

    def resume_job(self, job_id):
        return self.execute_job(job_id)

    def cancel_job(self, job_id):
        self.queue.request_cancel(job_id)
        return self.queue.get_job(job_id)

    def approve_report(self, job_id, reviewer_id, notes=None, expected_hash=None, expected_review_version=None):
        self.queue.update_report_review(job_id, HumanReviewStatus.APPROVED, reviewer_id, notes or 'Local offline review only; not publication authority', expected_hash, expected_review_version)
        return self.queue.get_job(job_id)

    def reject_report(self, job_id, reviewer_id, notes):
        self.queue.update_report_review(job_id, HumanReviewStatus.REJECTED, reviewer_id, notes)
        return self.queue.get_job(job_id)
