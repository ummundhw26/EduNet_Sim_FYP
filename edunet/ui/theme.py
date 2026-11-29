"""EduNet-Sim styling with readable cards in light and dark modes."""

import streamlit as st


BURGUNDY = "#8B1720"
RED = "#EF3B3A"
CREAM = "#F4E5DF"
ORANGE = "#DC7900"


def apply_theme():
    """Apply shared styling without hiding Streamlit controls."""
    st.html(
        """
        <style>
        /* Normal page text follows Streamlit's selected theme. */
        h1, h2, h3 {
            letter-spacing: -.025em;
        }

        /* Homepage hero */
        .edunet-hero {
            background: #F4E5DF;
            color: #33312E;
            border: 1px solid #E3CFC5;
            border-radius: 24px;
            padding: 2.5rem;
            margin: .6rem 0 1rem;
            overflow-wrap: anywhere;
        }

        .edunet-eyebrow {
            color: #8B1720;
            font-size: .76rem;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: .13em;
            margin-bottom: .75rem;
        }

        .edunet-hero h1 {
            color: #33312E !important;
            font-size: clamp(2.4rem, 5vw, 4.4rem);
            margin: 0 0 .6rem;
        }

        .edunet-hero h2 {
            color: #33312E !important;
            font-size: clamp(1.15rem, 2vw, 1.8rem);
            line-height: 1.4;
            max-width: 760px;
            margin: 0 0 1rem;
        }

        .edunet-hero p {
            color: #514A45 !important;
            max-width: 780px;
            line-height: 1.75;
        }

        .edunet-network {
            color: #8B1720;
            opacity: .65;
            margin-top: .8rem;
        }

        /* White module and detection-engine cards */
        [class*="st-key-module-card-"],
        [class*="st-key-engine-card-"] {
            background: #FFFFFF !important;
            color: #33312E !important;
            border-color: #E7CFC5;
            border-radius: 16px;
            min-height: 285px;
            box-shadow: 0 3px 14px rgba(80, 35, 24, .035);
        }

        [class*="st-key-module-card-"] h3,
        [class*="st-key-engine-card-"] h3 {
            color: #8B1720 !important;
        }

        [class*="st-key-module-card-"] h3 {
            min-height: 3.1em;
        }

        /* Dark descriptions remain readable on white cards. */
        [class*="st-key-module-card-"] p,
        [class*="st-key-module-card-"] small,
        [class*="st-key-engine-card-"] p,
        [class*="st-key-engine-card-"] small,
        .edunet-card-description {
            color: #514A45 !important;
        }

        .edunet-card-description {
            min-height: 7em;
            line-height: 1.6;
        }

        .edunet-icon {
            color: #8B1720 !important;
            font-size: 1.5rem;
            margin-bottom: .6rem;
        }

        [class*="st-key-module-card-"]:hover {
            border-color: #C99B89;
        }

        /* Card buttons */
        [class*="st-key-module-card-"] button,
        [class*="st-key-engine-card-"] button {
            background: #8B1720 !important;
            border-color: #8B1720 !important;
            color: #FFFFFF !important;
        }

        [class*="st-key-module-card-"] button p,
        [class*="st-key-module-card-"] button span,
        [class*="st-key-engine-card-"] button p,
        [class*="st-key-engine-card-"] button span {
            color: #FFFFFF !important;
        }

        [class*="st-key-module-card-"] button:hover,
        [class*="st-key-engine-card-"] button:hover {
            background: #A6242D !important;
            border-color: #A6242D !important;
        }

        /* Learning workflow */
        .edunet-workflow {
            display: grid;
            grid-template-columns: repeat(6, 1fr);
            gap: .65rem;
            padding: 1rem;
            margin: 1rem 0 2rem;
            background: #FFBE98;
            border-radius: 18px;
        }

        .edunet-step {
            border: 1px solid #DC9977;
            border-radius: 14px;
            padding: 1rem;
        }

        .edunet-step span {
            display: block;
            color: #8B1720 !important;
            font-weight: 700;
            font-size: .8rem;
            margin-bottom: .5rem;
        }

        .edunet-step strong {
            color: #33312E !important;
        }

        .edunet-step p {
            color: #514A45 !important;
            font-size: .85rem;
            line-height: 1.5;
        }

        /* Burgundy sidebar */
        [data-testid="stSidebar"] {
            background: #8B1720 !important;
        }

        .edunet-brand {
            font-size: 1.55rem;
            font-weight: 800;
        }

        [data-testid="stSidebar"] .edunet-brand {
            color: #FFFFFF !important;
        }

        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] small,
        [data-testid="stSidebar"] label {
            color: #F4E5DF !important;
        }

        [data-testid="stSidebar"] [data-testid="stIconMaterial"] {
            color: #FFFFFF !important;
        }

        [class*="st-key-nav-"] button {
            text-align: left;
            justify-content: flex-start;
            color: #FFFFFF !important;
        }

        [class*="st-key-nav-"] button:hover {
            background: #A6242D !important;
        }

        /* Primary buttons and active navigation */
        button[kind="primary"] {
            background: #D92D35 !important;
            border-color: #D92D35 !important;
            color: #FFFFFF !important;
        }

        button[kind="primary"] p {
            color: #FFFFFF !important;
        }

        button[kind="primary"]:hover {
            background: #BD222A !important;
            border-color: #BD222A !important;
        }

        /* Visible keyboard focus */
        button:focus-visible {
            outline: 3px solid #DC7900 !important;
            outline-offset: 3px;
        }

        /* Tablet layout */
        @media (max-width: 900px) {
            .edunet-workflow {
                grid-template-columns: repeat(3, 1fr);
            }
        }

        /* Mobile layout */
        @media (max-width: 600px) {
            .edunet-hero {
                padding: 1.4rem;
            }

            .edunet-workflow {
                grid-template-columns: repeat(2, 1fr);
            }

            .edunet-card-description,
            [class*="st-key-module-card-"],
            [class*="st-key-engine-card-"],
            [class*="st-key-module-card-"] h3 {
                min-height: 0;
            }
        }
        </style>
        """
    )


def style_figure(figure):
    """Keep Plotly charts readable in either app theme."""
    figure.update_layout(
        template="plotly_white",
        paper_bgcolor="#FAF8F6",
        plot_bgcolor="#FFFFFF",
        font_color="#33312E",
        title_font_color=BURGUNDY,
        colorway=[
            BURGUNDY,
            RED,
            ORANGE,
            "#FFBE98",
            "#6B625D",
        ],
        margin=dict(l=16, r=16, t=48, b=16),
    )
    return figure