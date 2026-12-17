from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from app.threat_intelligence.base import EngineCheckResult, IndicatorItem


@dataclass
class ScoredAssessment:
    risk_score: int
    risk_category: str
    risk_color: str
    risk_label: str
    confidence_level: str
    deduplicated_indicators: list[dict]
    sources_checked: list[str]
    sources_unavailable: list[str]
    uncertainty_notice: str


def _classify_risk(score: int) -> tuple[str, str, str]:
    if score <= 20:
        return "LOW_RISK", "green", "LOW RISK"
    if score <= 40:
        return "CAUTION", "yellow_green", "CAUTION"
    if score <= 60:
        return "MEDIUM_RISK", "orange", "MEDIUM RISK — BE CAREFUL"
    if score <= 80:
        return "HIGH_RISK", "red", "HIGH RISK — DANGEROUS"
    return "CRITICAL_RISK", "dark_red", "CRITICAL RISK — SEVERE THREAT"


def compute_risk_score(
    engines: list[EngineCheckResult],
    ai_scam_category: str | None = None,
) -> ScoredAssessment:
    """Calculate an explainable, deduplicated 0-100 risk score from multi-engine findings.

    - Weighted by severity, detection confidence, source reliability, and data freshness.
    - Deduplicates identical dedup_key findings and applies diminishing returns inside each
      correlation_group so correlated indicators cannot artificially inflate scores.
    - Tracks completed vs unavailable sources and always surfaces uncertainty notices.
    """
    sources_checked: list[str] = []
    sources_unavailable: list[str] = []
    raw_indicators: list[IndicatorItem] = []

    for engine in engines:
        if engine.status == "completed":
            sources_checked.append(engine.engine_name)
            raw_indicators.extend(engine.indicators)
        else:
            reason = engine.error_reason or engine.status
            sources_unavailable.append(f"{engine.engine_name} ({engine.status}: {reason})")

    # 1. Exact deduplication by dedup_key (keep highest effective contribution)
    by_dedup_key: dict[str, IndicatorItem] = {}
    for item in raw_indicators:
        effective = item.weight * item.confidence * item.source_reliability * item.freshness_factor
        existing = by_dedup_key.get(item.dedup_key)
        if existing is None:
            by_dedup_key[item.dedup_key] = item
        else:
            existing_eff = (
                existing.weight
                * existing.confidence
                * existing.source_reliability
                * existing.freshness_factor
            )
            if effective > existing_eff:
                by_dedup_key[item.dedup_key] = item

    unique_indicators = list(by_dedup_key.values())

    # 2. Diminishing returns within correlated indicator groups
    groups: dict[str, list[tuple[float, IndicatorItem]]] = defaultdict(list)
    for item in unique_indicators:
        eff = item.weight * item.confidence * item.source_reliability * item.freshness_factor
        groups[item.correlation_group].append((eff, item))

    decay_factors = [1.0, 0.45, 0.20, 0.08]
    group_totals: list[float] = []
    for _group_name, entries in groups.items():
        entries.sort(key=lambda pair: pair[0], reverse=True)
        group_score = 0.0
        for idx, (eff, _item) in enumerate(entries):
            factor = decay_factors[idx] if idx < len(decay_factors) else 0.05
            group_score += eff * factor
        # Cap any single correlation group so one category alone reflects its severity ceiling
        group_totals.append(min(group_score, 90.0))

    # Combine across distinct correlation groups via probabilistic union (1 - prod(1 - p))
    # scaled cleanly alongside top severity driver so genuine multi-signal attacks reach 80-100.
    if not group_totals:
        combined_score = 0.0
    else:
        max_group = max(group_totals)
        # Remaining independent groups add diminishing cumulative evidence
        other_groups = sorted(group_totals, reverse=True)[1:]
        additive = sum(g * 0.42 for g in other_groups)
        prob_union = 1.0
        for g in group_totals:
            prob_union *= 1.0 - min(0.95, g / 100.0)
        union_score = (1.0 - prob_union) * 100.0
        combined_score = max(max_group, min(100.0, 0.55 * (max_group + additive) + 0.45 * union_score))

    # 3. Independent high-severity engine agreement boost
    high_engines = {
        item.engine
        for item in unique_indicators
        if item.severity in {"high", "critical"} and item.confidence >= 0.7
    }
    if len(high_engines) >= 2:
        combined_score = min(100.0, combined_score + 6.0)

    final_score = int(round(max(0.0, min(100.0, combined_score))))
    risk_category, risk_color, risk_label = _classify_risk(final_score)

    # 4. Confidence level derived from completed engine coverage & average finding confidence
    total_engines = max(1, len(engines))
    coverage_ratio = len(sources_checked) / total_engines
    avg_ind_conf = (
        sum(i.confidence for i in unique_indicators) / len(unique_indicators)
        if unique_indicators
        else 0.65
    )

    if len(sources_checked) == 0 or (coverage_ratio < 0.35 and not unique_indicators):
        confidence_level = "Low"
    elif (coverage_ratio >= 0.65 and avg_ind_conf >= 0.72) or len(high_engines) >= 2:
        confidence_level = "High"
    else:
        confidence_level = "Medium"

    # 5. Honest uncertainty notice (never claim absolute safety)
    notice_parts: list[str] = []
    if final_score <= 20:
        notice_parts.append(
            "No significant known threats were detected in completed checks, but automated analysis "
            "cannot guarantee a link, file, or sender is 100% safe."
        )
    elif final_score <= 60:
        notice_parts.append(
            "Moderate or ambiguous risk signals were identified; verify independently through an official channel before acting."
        )
    else:
        notice_parts.append(
            "Strong threat indicators were detected across completed analyzers. Treat this item as unsafe unless verified out-of-band."
        )

    if sources_unavailable:
        notice_parts.append(
            f"{len(sources_unavailable)} engine(s) could not complete external/binary checks ({', '.join(s.split(' (')[0] for s in sources_unavailable[:3])})."
        )

    # Sort indicators highest impact first for presentation
    sorted_indicators = sorted(
        unique_indicators,
        key=lambda i: i.weight * i.confidence,
        reverse=True,
    )

    return ScoredAssessment(
        risk_score=final_score,
        risk_category=risk_category,
        risk_color=risk_color,
        risk_label=risk_label,
        confidence_level=confidence_level,
        deduplicated_indicators=[i.to_dict() for i in sorted_indicators],
        sources_checked=sources_checked,
        sources_unavailable=sources_unavailable,
        uncertainty_notice=" ".join(notice_parts),
    )
