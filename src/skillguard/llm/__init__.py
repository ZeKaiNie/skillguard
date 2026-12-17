"""Opt-in, evidence-bound LLM review for SkillGuard.

The static audit remains authoritative: this package can only append findings
whose source quote is verified against the frozen file snapshot.
"""

from .reviewer import (
    LLMConfig,
    ReviewResult,
    review_skill,
)

__all__ = ["LLMConfig", "ReviewResult", "review_skill"]
