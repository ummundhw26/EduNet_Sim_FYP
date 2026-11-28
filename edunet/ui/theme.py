"""Shared light theme using native Streamlit controls and stable custom classes."""
import streamlit as st

BURGUNDY = "#8B1720"
RED = "#EF3B3A"
CREAM = "#F4E5DF"
ORANGE = "#DC7900"


def apply_theme():
    # st-key-* classes are derived from our explicit container keys, never
    # generated CSS hashes. Built-in errors, toolbars and controls remain visible.
    st.html("""
    <style>
    h1, h2, h3 { color: #8B1720 !important; letter-spacing: -.025em; }
    .edunet-eyebrow { color: #8B1720; font-size: .76rem; font-weight: 700;
        text-transform: uppercase; letter-spacing: .13em; margin-bottom: .75rem; }
    .edunet-hero { background: linear-gradient(115deg,#F4E5DF,#FAF8F6 75%);
        border: 1px solid #E3CFC5; border-radius: 24px; padding: 2.5rem;
        position: relative; overflow: hidden; margin: .6rem 0 1rem; }
    .edunet-hero h1 { font-size: clamp(2.4rem,5vw,4.4rem); margin: 0 0 .6rem; }
    .edunet-hero h2 { font-size: clamp(1.15rem,2vw,1.8rem); line-height: 1.4;
        max-width: 760px; margin: 0 0 1rem; color: #33312E; }
    .edunet-hero p { color: #514A45; max-width: 780px; line-height: 1.75; }
    .edunet-brand { font-size: 1.55rem; color: #8B1720; font-weight: 800; }
    .edunet-network { color: #8B1720; opacity: .65; margin-top: .8rem; }
    .edunet-card-description { min-height: 7em; line-height: 1.6; }
    .edunet-icon { font-size: 1.5rem; margin-bottom: .6rem; }
    [class*="st-key-module-card-"], [class*="st-key-engine-card-"] {
        background: #FFFFFF; border-radius: 16px;
        box-shadow: 0 3px 14px rgba(80,35,24,.035); }
    [class*="st-key-module-card-"] { min-height: 285px; }
    [class*="st-key-module-card-"] h3 { min-height: 3.1em; }
    [class*="st-key-engine-card-"] { min-height: 285px; }
    [class*="st-key-module-card-"]:hover { border-color: #C99B89; }
    .edunet-workflow { display: grid; grid-template-columns: repeat(6,1fr);
        gap: .65rem; margin: 1rem 0 2rem; }
    .edunet-step { background: #FFFFFF; border: 1px solid #E3CFC5;
        border-radius: 14px; padding: 1rem; }
    .edunet-step span { display: block; color: #8B1720; font-weight: 700;
        font-size: .8rem; margin-bottom: .5rem; }
    .edunet-step strong { color: #33312E; }
    .edunet-step p { color: #6B625D; font-size: .85rem; line-height: 1.5; }
    [class*="st-key-nav-"] button { text-align: left; justify-content: flex-start; }
    [class*="st-key-nav-"] button[kind="primary"] { background: #8B1720;
        border-color: #8B1720; color: white; }
    button[kind="primary"] { color: #FFFFFF; background: #8B1720; border-color: #8B1720; }
    /* Primary red is used as a border/accent; burgundy ensures text contrast. */
    [class*="st-key-hero-start"] button { border: 2px solid #EF3B3A; }
    /* Light reference palette: native theme handles inputs and tables. */
    .edunet-hero { background: #F4E5DF; }
    .edunet-hero h1, .edunet-hero h2 { color: #33312E !important; }
    .edunet-workflow { background: #FFBE98; padding: 1rem; border-radius: 18px; }
    .edunet-step { background: transparent; border-color: #DC9977; }
    .edunet-step p { color: #514A45; }
    [class*="st-key-module-card-"], [class*="st-key-engine-card-"] {
        border-color: #E7CFC5;
    }
    button[kind="primary"] { background: #D92D35; border-color: #D92D35; color: #FFFFFF; }
    button[kind="primary"]:hover { background: #BD222A; border-color: #BD222A; }
    [data-testid="stSidebar"] { background: #8B1720; }
    [data-testid="stSidebar"] .edunet-brand { color: #FFFFFF; }
    [data-testid="stSidebar"] [class*="st-key-nav-"] button {
        color: #FFFFFF;
    }
    [data-testid="stSidebar"] [class*="st-key-nav-"] button[kind="primary"] {
        background: #D92D35; border-color: #D92D35; color: #FFFFFF;
    }
    [data-testid="stSidebar"] [class*="st-key-nav-"] button:hover {
        background: #A6242D; color: #FFFFFF;
    }
    @media(max-width: 900px) {
        .edunet-workflow { grid-template-columns: repeat(3,1fr); }
    }
    @media(max-width: 600px) {
        .edunet-hero { padding: 1.4rem; }
        .edunet-card-description, [class*="st-key-module-card-"] h3 { min-height: 0; }
        .edunet-workflow { grid-template-columns: repeat(2,1fr); }
        [class*="st-key-module-card-"], [class*="st-key-engine-card-"] { min-height: 0; }
    }
    /* Light sidebar text */
        [data-testid="stSidebar"] p,
        [data-testid="stSidebar"] small,
        [data-testid="stSidebar"] label {
        color: #F4E5DF !important;
    }

    /* Sidebar collapse/expand icon */
    [data-testid="stSidebar"] [data-testid="stIconMaterial"] {
    color: #FFFFFF !important;
    }
    </style>
    """)


def style_figure(figure):
    """Apply branding without changing the chart data or classifications."""
    figure.update_layout(
        paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="#FFFFFF",
        font_color="#574934", title_font_color=BURGUNDY,
        colorway=[BURGUNDY, RED, ORANGE, "#FFBE98", "#6B625D"],
        margin=dict(l=16, r=16, t=48, b=16),
    )
    return figure
