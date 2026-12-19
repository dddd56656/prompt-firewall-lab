"""prompt-firewall-lab: Pure-stdlib layered prompt firewall & evaluation arena."""

from .attacks import (
    CATEGORIES,
    DEFAULT_CANARY,
    TestSample,
    get_attack_samples,
    get_benign_samples,
    get_corpus,
)
from .eval_arena import run_benchmark
from .pipeline import (
    ALLOWED_TOOLS,
    PROFILES,
    LayerResult,
    NormalizationReport,
    PIIScrubber,
    PromptFirewall,
    ScanResult,
    normalize_text,
    scan_prompt,
)

__version__ = "1.0.0"

__all__ = [
    "ALLOWED_TOOLS",
    "CATEGORIES",
    "DEFAULT_CANARY",
    "PROFILES",
    "LayerResult",
    "NormalizationReport",
    "PIIScrubber",
    "PromptFirewall",
    "ScanResult",
    "TestSample",
    "__version__",
    "get_attack_samples",
    "get_benign_samples",
    "get_corpus",
    "normalize_text",
    "run_benchmark",
    "scan_prompt",
]
