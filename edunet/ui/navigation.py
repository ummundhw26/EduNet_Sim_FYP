"""Persistent navigation for the sidebar and homepage."""

import streamlit as st


PAGES = {
    "home": "Home",
    "analyzer": "Dashboard & Traffic Analyzer",
    "features": "Feature Inspection List",
    "simulator": "What-If Attack Simulator",
    "tree": "Decision Tree Logic Inspector",
    "live": "Real-Time Packet Capture",
}

GROUPS = [
    ("MAIN", [("home", "⌂"), ("analyzer", "▥")]),
    (
        "LEARNING",
        [("features", "≡"), ("simulator", "◇"), ("tree", "⑂")],
    ),
    ("LIVE MONITORING", [("live", "◎")]),
]


def navigate(page, live_focus=False):
    """Change the active module through a Streamlit callback."""
    if page not in PAGES:
        raise ValueError(f"Unknown module: {page}")

    st.session_state["edunet_page"] = page
    st.session_state["edunet_live_focus"] = live_focus


def render_navigation():
    """Render grouped navigation and return the active module key."""
    page = st.session_state.setdefault("edunet_page", "home")

    if page not in PAGES:
        navigate("home")
        page = "home"

    with st.sidebar:
        st.html(
            '<div class="edunet-brand">EduNet-Sim 🛡️</div>'
        )
        st.caption("A NETWORK SECURITY LEARNING LAB")

        for heading, entries in GROUPS:
            st.divider()
            st.caption(heading)

            for key, icon in entries:
                st.button(
                    f"{icon}  {PAGES[key]}",
                    key=f"nav-{key}",
                    width="stretch",
                    type="primary" if page == key else "tertiary",
                    on_click=navigate,
                    args=(key,),
                )

        st.divider()
        st.caption("Learn · Explore · Simulate · Analyze")
        st.caption(
            "Use authorized traffic. Interpret predictions with context."
        )

    return page