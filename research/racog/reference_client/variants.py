"""Independent validation client configuration variants (zero shared policy imports)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional


@dataclass(frozen=True)
class RvcVariantConfig:
    variant_id: str
    rd_ms: float
    cad_ms: float
    dispatch_delay_ms: float = 0.0
    wait_all_dns: bool = False
    failure_responsive: bool = False
    fr_dmin_ms: float = 10.0
    expected_delta_i_ms: Optional[float] = None
    expected_delta_f_ms: Optional[float] = None
    description: str = ""

    def __post_init__(self) -> None:
        if self.rd_ms < 0.0 or self.cad_ms < 0.0 or self.dispatch_delay_ms < 0.0 or self.fr_dmin_ms < 0.0:
            raise ValueError(f"Negative timer durations are prohibited in {self.variant_id}")


RVC_VARIANTS: Dict[str, RvcVariantConfig] = {
    "RVC-BASE": RvcVariantConfig(
        variant_id="RVC-BASE",
        rd_ms=50.0,
        cad_ms=250.0,
        expected_delta_i_ms=0.0,
        expected_delta_f_ms=0.0,
        description="Baseline matching RD50 / CAD250 fixed-timer policy",
    ),
    "RVC-CAD150": RvcVariantConfig(
        variant_id="RVC-CAD150",
        rd_ms=50.0,
        cad_ms=150.0,
        expected_delta_i_ms=0.0,
        expected_delta_f_ms=-100.0,
        description="Injected CAD deviation -100 ms",
    ),
    "RVC-CAD200": RvcVariantConfig(
        variant_id="RVC-CAD200",
        rd_ms=50.0,
        cad_ms=200.0,
        expected_delta_i_ms=0.0,
        expected_delta_f_ms=-50.0,
        description="Injected CAD deviation -50 ms",
    ),
    "RVC-CAD300": RvcVariantConfig(
        variant_id="RVC-CAD300",
        rd_ms=50.0,
        cad_ms=300.0,
        expected_delta_i_ms=0.0,
        expected_delta_f_ms=50.0,
        description="Injected CAD deviation +50 ms",
    ),
    "RVC-CAD350": RvcVariantConfig(
        variant_id="RVC-CAD350",
        rd_ms=50.0,
        cad_ms=350.0,
        expected_delta_i_ms=0.0,
        expected_delta_f_ms=100.0,
        description="Injected CAD deviation +100 ms",
    ),
    "RVC-RD0": RvcVariantConfig(
        variant_id="RVC-RD0",
        rd_ms=0.0,
        cad_ms=250.0,
        expected_delta_i_ms=-50.0,
        expected_delta_f_ms=0.0,
        description="Injected RD deviation -50 ms (under delayed AAAA)",
    ),
    "RVC-RD100": RvcVariantConfig(
        variant_id="RVC-RD100",
        rd_ms=100.0,
        cad_ms=250.0,
        expected_delta_i_ms=50.0,
        expected_delta_f_ms=0.0,
        description="Injected RD deviation +50 ms (under delayed AAAA)",
    ),
    "RVC-RD150": RvcVariantConfig(
        variant_id="RVC-RD150",
        rd_ms=150.0,
        cad_ms=250.0,
        expected_delta_i_ms=100.0,
        expected_delta_f_ms=0.0,
        description="Injected RD deviation +100 ms (under delayed AAAA)",
    ),
    "RVC-WAITALL": RvcVariantConfig(
        variant_id="RVC-WAITALL",
        rd_ms=0.0,
        cad_ms=250.0,
        wait_all_dns=True,
        description="Wait for all A, AAAA, and HTTPS responses before launching",
    ),
    "RVC-DISPATCH50": RvcVariantConfig(
        variant_id="RVC-DISPATCH50",
        rd_ms=50.0,
        cad_ms=250.0,
        dispatch_delay_ms=50.0,
        expected_delta_i_ms=50.0,
        expected_delta_f_ms=0.0,
        description="Injected +50 ms pre-socket dispatch delay",
    ),
    "RVC-DISPATCH100": RvcVariantConfig(
        variant_id="RVC-DISPATCH100",
        rd_ms=50.0,
        cad_ms=250.0,
        dispatch_delay_ms=100.0,
        expected_delta_i_ms=100.0,
        expected_delta_f_ms=0.0,
        description="Injected +100 ms pre-socket dispatch delay",
    ),
    "RVC-FR-D10": RvcVariantConfig(
        variant_id="RVC-FR-D10",
        rd_ms=50.0,
        cad_ms=250.0,
        failure_responsive=True,
        fr_dmin_ms=10.0,
        description="Failure-responsive variant with 10 ms minimum spacing",
    ),
    "RVC-FR-D100": RvcVariantConfig(
        variant_id="RVC-FR-D100",
        rd_ms=50.0,
        cad_ms=250.0,
        failure_responsive=True,
        fr_dmin_ms=100.0,
        description="Failure-responsive variant with 100 ms recommended minimum spacing",
    ),
}
