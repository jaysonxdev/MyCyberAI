"""Continuous Learning Subsystem for MyCyberAI."""
from .models import (
    ChallengeCategory,
    DatasetSplit,
    SyntheticChallenge,
    ChallengeEvaluation,
    ContaminationReport,
    CandidateImprovement,
    CycleReport,
    LearningCheckpoint,
)
from .dataset import ContinuousLearningDatasetManager
from .evaluator import ChallengeEvaluator
from .engine import ContinuousLearningEngine, get_continuous_learning_engine
from .adapter import attach_continuous_learning_to_app, attach_learning_to_agents
from .routes import router as learning_engine_router

__all__ = [
    "ChallengeCategory",
    "DatasetSplit",
    "SyntheticChallenge",
    "ChallengeEvaluation",
    "ContaminationReport",
    "CandidateImprovement",
    "CycleReport",
    "LearningCheckpoint",
    "ContinuousLearningDatasetManager",
    "ChallengeEvaluator",
    "ContinuousLearningEngine",
    "get_continuous_learning_engine",
    "attach_continuous_learning_to_app",
    "attach_learning_to_agents",
    "learning_engine_router",
]
