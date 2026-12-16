"""Plotly visual components: automotive RPM-style semicircular risk gauge and telemetry charts."""

from __future__ import annotations

import math
from typing import Dict, List, Tuple

import plotly.graph_objects as go

from core.models import RiskClassification, SecurityVerdict


def _arc_points(
    start_score: float,
    end_score: float,
    radius_outer: float,
    radius_inner: float,
    steps: int = 32,
) -> Tuple[List[float], List[float]]:
    """Build closed polygon coordinates for a semicircular gauge arc segment (0=left 180°, 100=right 0°)."""
    outer_x: List[float] = []
    outer_y: List[float] = []
    inner_x: List[float] = []
    inner_y: List[float] = []

    for i in range(steps + 1):
        s = start_score + (end_score - start_score) * (i / steps)
        theta = math.radians(180.0 - (s / 100.0) * 180.0)
        outer_x.append(radius_outer * math.cos(theta))
        outer_y.append(radius_outer * math.sin(theta))
        inner_x.append(radius_inner * math.cos(theta))
        inner_y.append(radius_inner * math.sin(theta))

    xs = outer_x + list(reversed(inner_x)) + [outer_x[0]]
    ys = outer_y + list(reversed(inner_y)) + [outer_y[0]]
    return xs, ys


def _needle_polygon(score: float, length: float = 0.76, base_half_width: float = 0.032) -> Tuple[List[float], List[float]]:
    """Compute tapered tachometer needle polygon coordinates for a given 0-100 score."""
    clamped = max(0.0, min(100.0, float(score)))
    theta = math.radians(180.0 - (clamped / 100.0) * 180.0)
    tip_x = length * math.cos(theta)
    tip_y = length * math.sin(theta)

    perp = theta + math.pi / 2.0
    tail_len = -0.10
    tail_x = tail_len * math.cos(theta)
    tail_y = tail_len * math.sin(theta)

    left_x = tail_x + base_half_width * math.cos(perp)
    left_y = tail_y + base_half_width * math.sin(perp)
    right_x = tail_x - base_half_width * math.cos(perp)
    right_y = tail_y - base_half_width * math.sin(perp)
    return [left_x, tip_x, right_x, left_x], [left_y, tip_y, right_y, left_y]


def _score_accent_color(classification: RiskClassification) -> str:
    return {
        RiskClassification.LOW: "#22C55E",
        RiskClassification.GUARDED: "#EAB308",
        RiskClassification.ELEVATED: "#F97316",
        RiskClassification.HIGH: "#FF3030",
        RiskClassification.CRITICAL: "#FF3030",
    }[classification]


def build_rpm_risk_gauge(
    score: int,
    classification: RiskClassification,
    verdict: SecurityVerdict,
) -> go.Figure:
    """Build a dark automotive RPM-style semicircular risk gauge using Plotly."""
    clamped_score = max(0, min(100, int(score)))
    accent = _score_accent_color(classification)

    fig = go.Figure()

    # 1. Outer subtle metallic dial backing arc
    bg_x, bg_y = _arc_points(0, 100, 1.03, 0.72, steps=80)
    fig.add_trace(
        go.Scatter(
            x=bg_x,
            y=bg_y,
            fill="toself",
            fillcolor="#121212",
            line=dict(color="#2A2A2A", width=1.5),
            hoverinfo="skip",
            showlegend=False,
        )
    )

    # 2. Risk zones matching RepoGuard thresholds
    zones = [
        (0, 19.5, "rgba(34, 197, 94, 0.88)", "0–19 LOW"),
        (20, 39.5, "rgba(234, 179, 8, 0.88)", "20–39 GUARDED"),
        (40, 69.5, "rgba(249, 115, 22, 0.90)", "40–69 ELEVATED"),
        (70, 89.5, "rgba(255, 48, 48, 0.90)", "70–89 HIGH"),
        (90, 100, "rgba(185, 28, 28, 0.98)", "90–100 CRITICAL"),
    ]
    for z_start, z_end, z_color, z_label in zones:
        zx, zy = _arc_points(z_start, z_end, 0.98, 0.83, steps=24)
        fig.add_trace(
            go.Scatter(
                x=zx,
                y=zy,
                fill="toself",
                fillcolor=z_color,
                line=dict(color="#080808", width=1),
                name=z_label,
                hovertemplate=f"<b>{z_label}</b><extra></extra>",
                showlegend=False,
            )
        )

    # 3. Inner tachometer track ring
    inner_x, inner_y = _arc_points(0, 100, 0.80, 0.785, steps=60)
    fig.add_trace(
        go.Scatter(
            x=inner_x,
            y=inner_y,
            fill="toself",
            fillcolor="#242424",
            line=dict(color="#242424", width=0.5),
            hoverinfo="skip",
            showlegend=False,
        )
    )

    # 4. Minor & Major RPM tick marks and numeric dial labels
    minor_x: List[float] = []
    minor_y: List[float] = []
    major_x: List[float] = []
    major_y: List[float] = []
    label_x: List[float] = []
    label_y: List[float] = []
    label_text: List[str] = []

    for val in range(0, 101, 2):
        theta = math.radians(180.0 - (val / 100.0) * 180.0)
        is_major = val % 10 == 0
        r_out = 0.82
        r_in = 0.74 if is_major else 0.78
        target_x = major_x if is_major else minor_x
        target_y = major_y if is_major else minor_y
        target_x.extend([r_in * math.cos(theta), r_out * math.cos(theta), None])
        target_y.extend([r_in * math.sin(theta), r_out * math.sin(theta), None])

        if val % 20 == 0 or val == 90 or val == 70:
            r_lbl = 0.63
            label_x.append(r_lbl * math.cos(theta))
            label_y.append(r_lbl * math.sin(theta))
            label_text.append(str(val))

    fig.add_trace(
        go.Scatter(
            x=minor_x,
            y=minor_y,
            mode="lines",
            line=dict(color="#4A4A4A", width=1.2),
            hoverinfo="skip",
            showlegend=False,
        )
    )
    fig.add_trace(
        go.Scatter(
            x=major_x,
            y=major_y,
            mode="lines",
            line=dict(color="#D4D4D4", width=2.4),
            hoverinfo="skip",
            showlegend=False,
        )
    )
    fig.add_trace(
        go.Scatter(
            x=label_x,
            y=label_y,
            mode="text",
            text=label_text,
            textfont=dict(family="JetBrains Mono, monospace", size=12, color="#929292"),
            hoverinfo="skip",
            showlegend=False,
        )
    )

    # 5. Tapered needle trace (final position immediately visible)
    nx, ny = _needle_polygon(clamped_score)
    needle_trace_idx = len(fig.data)
    fig.add_trace(
        go.Scatter(
            x=nx,
            y=ny,
            fill="toself",
            fillcolor="#F5F5F5",
            line=dict(color=accent, width=1.6),
            hovertemplate=f"<b>Risk Score: {clamped_score}/100</b><extra></extra>",
            showlegend=False,
        )
    )

    # 6. Center metallic hub
    hub_theta = [math.radians(a) for a in range(0, 365, 10)]
    fig.add_trace(
        go.Scatter(
            x=[0.095 * math.cos(t) for t in hub_theta],
            y=[0.095 * math.sin(t) for t in hub_theta],
            fill="toself",
            fillcolor="#181818",
            line=dict(color="#B91C1C", width=3),
            hoverinfo="skip",
            showlegend=False,
        )
    )
    fig.add_trace(
        go.Scatter(
            x=[0.032 * math.cos(t) for t in hub_theta],
            y=[0.032 * math.sin(t) for t in hub_theta],
            fill="toself",
            fillcolor=accent,
            line=dict(color=accent, width=1),
            hoverinfo="skip",
            showlegend=False,
        )
    )

    # 7. Digital readout below hub
    fig.add_annotation(
        x=0,
        y=-0.23,
        text=f"<b>{clamped_score}</b><span style='font-size:18px;color:#929292'> / 100</span>",
        showarrow=False,
        font=dict(family="JetBrains Mono, monospace", size=42, color="#F5F5F5"),
    )
    fig.add_annotation(
        x=0,
        y=-0.42,
        text=f"<b>{classification.value} RISK</b>",
        showarrow=False,
        font=dict(family="Inter, sans-serif", size=15, color=accent),
    )
    fig.add_annotation(
        x=0,
        y=-0.54,
        text=verdict.value,
        showarrow=False,
        font=dict(family="Inter, sans-serif", size=12, color="#929292"),
    )

    # Smooth needle sweep frames (replayable via subtle Sweep button or supported frontends)
    frames = []
    sweep_steps = [0, round(clamped_score * 0.35), round(clamped_score * 0.72), clamped_score]
    for step_val in sweep_steps:
        fx, fy = _needle_polygon(step_val)
        frames.append(
            go.Frame(
                data=[go.Scatter(x=fx, y=fy)],
                traces=[needle_trace_idx],
                name=f"s_{step_val}",
            )
        )
    fig.frames = frames

    fig.update_layout(
        paper_bgcolor="#111111",
        plot_bgcolor="#111111",
        margin=dict(l=16, r=16, t=18, b=10),
        height=390,
        xaxis=dict(
            range=[-1.15, 1.15],
            visible=False,
            fixedrange=True,
            scaleanchor="y",
            scaleratio=1,
        ),
        yaxis=dict(
            range=[-0.64, 1.12],
            visible=False,
            fixedrange=True,
        ),
        hoverlabel=dict(
            bgcolor="#181818",
            bordercolor="#333333",
            font=dict(color="#F5F5F5", family="Inter, sans-serif"),
        ),
    )
    return fig


def build_category_breakdown_chart(category_scores: Dict[str, int]) -> go.Figure:
    """Horizontal bar chart of weighted risk contribution across security domains."""
    if not category_scores:
        categories = ["No Risk Signals"]
        values = [0]
        colors = ["#22C55E"]
    else:
        sorted_items = sorted(category_scores.items(), key=lambda x: x[1])
        categories = [k for k, _ in sorted_items]
        values = [v for _, v in sorted_items]
        colors = [
            "#FF3030" if v >= 50 else ("#F97316" if v >= 25 else ("#EAB308" if v >= 10 else "#60A5FA"))
            for v in values
        ]

    fig = go.Figure(
        go.Bar(
            x=values,
            y=categories,
            orientation="h",
            marker=dict(color=colors, line=dict(color="#262626", width=1)),
            text=[f"{v}" for v in values],
            textposition="outside",
            textfont=dict(family="JetBrains Mono, monospace", color="#F5F5F5", size=12),
            hovertemplate="<b>%{y}</b>: %{x} risk pts<extra></extra>",
        )
    )
    fig.update_layout(
        paper_bgcolor="#111111",
        plot_bgcolor="#111111",
        margin=dict(l=10, r=36, t=14, b=14),
        height=260,
        xaxis=dict(
            range=[0, max(30, max(values) + 15)],
            gridcolor="#222222",
            zerolinecolor="#2A2A2A",
            tickfont=dict(color="#929292", family="JetBrains Mono, monospace", size=11),
            title=None,
        ),
        yaxis=dict(
            gridcolor="#181818",
            tickfont=dict(color="#F5F5F5", family="Inter, sans-serif", size=12),
            title=None,
        ),
    )
    return fig
