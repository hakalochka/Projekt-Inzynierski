from __future__ import annotations

import base64
import html
import io
import os
from pathlib import Path

import pandas as pd
import plotly.express as px
import requests
import streamlit as st
from PIL import Image

import wazuh_client as wc

# ---------------------------------------------------------------- kolory i ustawienia
# Paleta pastelowa: cyjan = niski, żółty = średni, fiolet = wysoki, róż = krytyczny, zielony = OK
GREEN, CYAN, YELLOW, PURPLE, PINK = "#B6E8B2", "#90F8FF", "#FFF092", "#9770E8", "#FF60D0"
SEVERITY_COLORS = {
    wc.SEVERITY_ORDER[0]: CYAN,
    wc.SEVERITY_ORDER[1]: YELLOW,
    wc.SEVERITY_ORDER[2]: PURPLE,
    wc.SEVERITY_ORDER[3]: PINK,
}
PASTEL = [PINK, PURPLE, CYAN, YELLOW, GREEN, "#ffffff"]
TEXT_DARK = "#3b2a6e"          # ciemny tekst na pastelowych plakietkach

RANGES = {"Ostatnia godzina": 1, "Ostatnie 24 godziny": 24, "Ostatnie 7 dni": 24 * 7, "Ostatnie 30 dni": 24 * 30}
ICONS = Path(__file__).parent / "icons"

# widoki panelu: klucz -> (nazwa, plik ikony)
VIEWS = {
    "przeglad": ("Przegląd", "icons8-bar-chart-64.png"),
    "mitre": ("MITRE ATT&CK", "icons8-target-64.png"),
    "zrodla": ("Źródła ataków", "icons8-globe-64.png"),
    "lista": ("Lista alertów", "icons8-document-64.png"),
    "ml": ("Wykrycia ML", "icons8-robot-64.png"),
    "info": ("Ustawienia", "icons8-settings-64.png"),
}

st.set_page_config(page_title="Panel alertów", page_icon=str(ICONS / "icons8-shield-64.png"), layout="wide")


# ---------------------------------------------------------------- ikony
@st.cache_data
def icon_image(name: str, white: bool = True) -> Image.Image | None:
    """Wczytuje ikonę z folderu icons; white=True maluje ją na biało (przezroczystość zostaje)."""
    path = ICONS / name
    if not path.exists():
        return None
    img = Image.open(path).convert("RGBA")
    if white:
        alpha = img.getchannel("A")
        w = Image.new("L", img.size, 255)
        img = Image.merge("RGBA", (w, w, w, alpha))
    return img


@st.cache_data
def icon_b64(name: str, white: bool = True) -> str:
    img = icon_image(name, white)
    if img is None:
        return ""
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return base64.b64encode(buf.getvalue()).decode()


# ---------------------------------------------------------------- wygląd (CSS)
st.markdown(f"""
<style>
@import url('https://fonts.googleapis.com/css2?family=Outfit:wght@100..900&display=swap');
html, body, [class*="css"], .stApp, .stApp * {{font-family: 'Outfit', sans-serif !important;}}
[data-testid="stIconMaterial"], .material-symbols-rounded, [class*="material-icons"] {{font-family: 'Material Symbols Rounded' !important;}}

/* responsywność: kolumny zawijają się, gdy robi się wąsko */
[data-testid="stHorizontalBlock"] {{flex-wrap: wrap; gap: 1rem;}}
[data-testid="stColumn"] {{min-width: min(100%, 380px);}}
.head {{display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;}}
.head .title {{font-size: clamp(36px, 5.5vw, 68px); font-weight: 600; line-height: 1.05;}}
.head .pills {{display: flex; flex-wrap: wrap; gap: 8px;}}
.kpis {{display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin: 18px 0 8px;}}
@media (max-width: 640px) {{
  .block-container {{padding-left: 1rem; padding-right: 1rem;}}
  .kpi .v {{font-size: 28px;}}
}}
.stApp {{background: linear-gradient(120deg, #8e86cf 0%, #a596d4 40%, #d4a6c8 80%, #eab3c6 100%) fixed;}}
[data-testid="stHeader"] {{background: transparent;}}
.block-container {{padding-top: 2.2rem;}}

/* pasek boczny */
[data-testid="stSidebar"] {{background: rgba(255,255,255,.10); backdrop-filter: blur(14px);
    border-right: 1px solid rgba(255,255,255,.28);}}
[data-testid="stSidebar"] [data-baseweb="select"] > div {{background: rgba(255,255,255,.14);
    border: 1px solid rgba(255,255,255,.28); border-radius: 12px;}}
[data-baseweb="tag"] {{background: {GREEN} !important; border-radius: 999px !important;}}
[data-baseweb="tag"] span {{color: {TEXT_DARK} !important; font-weight: 600;}}

/* przyciski nawigacji */
[class*="st-key-nav_"] button {{background-color: rgba(255,255,255,.14); border: 1px solid rgba(255,255,255,.28);
    border-radius: 999px; justify-content: flex-start; padding-left: 52px; min-height: 46px;
    background-repeat: no-repeat; background-position: 16px center; background-size: 22px;}}
[class*="st-key-nav_"] button:hover {{background-color: rgba(255,255,255,.26); border-color: #ffffff;}}
[class*="st-key-nav_"] button p {{color: #ffffff; font-size: 14px;}}
.st-key-odswiez button {{background: linear-gradient(90deg, {PURPLE}, {PINK}); border: 0; border-radius: 999px;}}
.st-key-odswiez button p {{color: #ffffff; font-weight: 600;}}

/* szklane karty (st.container z key zaczynającym się od "card") */
[class*="st-key-card"] {{background: rgba(255,255,255,.16); border: 1px solid rgba(255,255,255,.30);
    border-radius: 20px; padding: 18px 20px; backdrop-filter: blur(16px);
    box-shadow: 0 8px 30px rgba(60,30,120,.12);}}
.card-title {{font-weight: 600; font-size: 15px; margin-bottom: 2px;}}

/* kafelki z liczbami */
.kpi {{background: rgba(255,255,255,.16); border: 1px solid rgba(255,255,255,.30); border-top: 3px solid;
    border-radius: 20px; padding: 16px 20px; backdrop-filter: blur(16px); height: 100%;}}
.kpi .t {{font-size: 13px; opacity: .8;}}
.kpi .v {{font-size: clamp(26px, 2.6vw, 34px); font-weight: 600; line-height: 1.2;}}
.kpi .s {{font-size: 12.5px; opacity: .8;}}

/* nagłówek */
.pill {{display: inline-block; background: rgba(255,255,255,.16); border: 1px solid rgba(255,255,255,.30);
    border-radius: 999px; padding: 7px 14px; font-size: 13px; white-space: nowrap;}}
.dot {{display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 7px;}}

/* ostatnie zdarzenia */
.ev {{display: flex; gap: 12px; align-items: flex-start; padding: 10px 0;
    border-bottom: 1px solid rgba(255,255,255,.18); font-size: 13.5px;}}
.ev:last-child {{border-bottom: 0;}}
.ev .ico {{width: 30px; height: 30px; border-radius: 10px; display: grid; place-items: center; flex: none;
    font-weight: 700; color: {TEXT_DARK};}}
.ev .meta {{font-size: 11.5px; opacity: .75; margin-top: 2px;}}
.badge {{font-size: 11px; padding: 1px 8px; border-radius: 999px; color: {TEXT_DARK}; font-weight: 700; margin-left: 6px;}}

/* status systemu w pasku bocznym */
.status {{background: rgba(255,255,255,.12); border: 1px solid rgba(255,255,255,.28); border-radius: 16px;
    padding: 12px 14px; font-size: 13px; line-height: 2;}}
</style>
""", unsafe_allow_html=True)


# ---------------------------------------------------------------- pomocnicze
def chart(fig, height=340, legend_bottom=False):
    """Wspólny wygląd wykresów: przezroczyste tło, biały tekst, zaokrąglone słupki."""
    title = fig.layout.title.text
    if title:
        st.markdown(f'<div class="card-title">{title}</div>', unsafe_allow_html=True)
    fig.update_layout(title_text="", height=height, margin=dict(l=10, r=10, t=10, b=10), bargap=0.3,
                      paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color="#ffffff"), barcornerradius=5,
                      legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, title_text=""),
                      hoverlabel=dict(namelength=-1))
    if legend_bottom:
        fig.update_layout(legend=dict(orientation="h", yanchor="top", y=-0.02, x=0.5, xanchor="center"))
    elif fig.layout.showlegend is not False and len(fig.data) > 1:
        fig.update_layout(margin=dict(l=10, r=10, t=40, b=10))
    fig.update_xaxes(showgrid=False, linecolor="rgba(255,255,255,.3)")
    fig.update_yaxes(gridcolor="rgba(255,255,255,.18)", gridwidth=0.5, zeroline=False)
    fig.update_traces(marker_line_width=0, selector=dict(type="bar"))
    st.plotly_chart(fig, width="stretch")


def kpi(title, value, sub, color):
    return (f'<div class="kpi" style="border-top-color:{color}"><div class="t">{title}</div>'
            f'<div class="v">{value}</div><div class="s">{sub}</div></div>')


@st.cache_data(ttl=60, show_spinner="Pobieranie alertów z Wazuh Indexer...")
def load(hours: float, demo: bool):
    start, end = wc.utc_range(hours)
    if demo:
        docs = wc.demo_alerts(start, end)
        total = len(docs)
    else:
        docs, total = wc.fetch_alerts(wc.IndexerConfig.from_env(), start, end)
    return wc.to_dataframe(docs), total, start, end


# ---------------------------------------------------------------- pasek boczny: logo i nawigacja
shield = icon_image("icons8-shield-64.png", white=True)
if shield is not None:
    st.logo(shield, size="large")
st.sidebar.title("Asystent bezpieczeństwa")

if "view" not in st.session_state:
    st.session_state.view = "przeglad"

nav_css = []
for key, (label, icon) in VIEWS.items():
    active = st.session_state.view == key
    b64 = icon_b64(icon, white=not active)
    rule = f".st-key-nav_{key} button {{background-image: url(data:image/png;base64,{b64});"
    if active:
        rule += f" background-color: #ffffff; border-color: #ffffff;}} .st-key-nav_{key} button p {{color: {TEXT_DARK}; font-weight: 600;}}"
    else:
        rule += "}"
    nav_css.append(rule)
    if st.sidebar.button(label, key=f"nav_{key}", width="stretch"):
        st.session_state.view = key
        st.rerun()
st.sidebar.markdown(f"<style>{' '.join(nav_css)}</style>", unsafe_allow_html=True)

# ---------------------------------------------------------------- pasek boczny: filtry
st.sidebar.divider()
demo = os.getenv("DEMO", "0") == "1"
range_label = st.sidebar.selectbox("Zakres czasu", list(RANGES), index=1)
if st.sidebar.button("Odśwież dane", key="odswiez", width="stretch"):
    load.clear()

try:
    df_all, total, start, end = load(RANGES[range_label], demo)
except requests.exceptions.RequestException as e:
    st.error("Nie udało się połączyć z Wazuh Indexer. Sprawdź adres, login i hasło "
             "(zmienne WAZUH_INDEXER_*) oraz czy usługa wazuh-indexer działa.")
    st.code(str(e))
    st.stop()

agents = sorted(df_all["agent"].unique()) if not df_all.empty else []
sel_agents = st.sidebar.multiselect("Agenci", agents, default=agents)
min_level = st.sidebar.slider("Minimalny poziom reguły", 0, 15, 0)

df = df_all[df_all["agent"].isin(sel_agents) & (df_all["poziom"] >= min_level)]
sigma = df[df["grupy"].str.contains("sigma", na=False)]
ml = wc.ml_alerts(df)

# status systemu
src_color = YELLOW if demo else GREEN
src_text = "Dane demonstracyjne" if demo else "Wazuh Indexer"
rows = [f'<span class="dot" style="background:{src_color}"></span>{src_text}']
rows += [f'<span class="dot" style="background:{GREEN}"></span>{html.escape(a)}' for a in agents]
rows.append(f'<span class="dot" style="background:{GREEN if not ml.empty else YELLOW}"></span>'
            f'Model ML {"(są wykrycia)" if not ml.empty else "(brak wykryć)"}')
st.sidebar.markdown('<div class="status"><b>Status systemu</b><br>' + "<br>".join(rows) + "</div>",
                    unsafe_allow_html=True)
st.sidebar.caption("Dane odświeżają się automatycznie co 60 s.")

# ---------------------------------------------------------------- nagłówek
local = lambda t: pd.Timestamp(t).tz_convert(wc.LOCAL_TZ).strftime("%d.%m.%Y %H:%M")
status = "Tryb demo: dane syntetyczne" if demo else f"Wazuh połączony · {len(agents)} agentów"
st.markdown(f'<div class="head"><div><div class="title">Panel alertów bezpieczeństwa</div>'
            f'<div style="opacity:.8">{range_label}: {local(start)} – {local(end)}</div></div>'
            f'<div class="pills"><span class="pill"><span class="dot" style="background:{src_color}"></span>{status}</span>'
            f'<span class="pill">{range_label}</span></div></div>', unsafe_allow_html=True)
if total > len(df_all):
    st.info(f"W zakresie jest {total:,} alertów; analizowane jest {len(df_all):,} najnowszych.".replace(",", " "))
st.write("")

# ---------------------------------------------------------------- kafelki
n = len(df)
medium = int((df["kategoria"] == wc.SEVERITY_ORDER[1]).sum())
high = int((df["poziom"] >= 12).sum())
st.markdown('<div class="kpis">'
            + kpi("Alerty", f"{n:,}".replace(",", " "), "w wybranym zakresie", CYAN)
            + kpi("Średnie (7–11)", medium, f"{(100 * medium / n if n else 0):.0f}% wszystkich", YELLOW)
            + kpi("Wysokie i krytyczne", high, "brak" if high == 0 else "wymaga uwagi", PINK)
            + kpi("Wykrycia Sigma", len(sigma), "SSH · skan portów", PURPLE)
            + kpi("Unikalne IP źródłowe", df["zrodlo_ip"].nunique(), "adresy z alertami", GREEN)
            + "</div>", unsafe_allow_html=True)
st.write("")

if df.empty:
    st.info("Brak alertów dla wybranych filtrów.")
    st.stop()

view = st.session_state.view

# ---------------------------------------------------------------- przegląd
if view == "przeglad":
    left, right = st.columns([3, 1.3])
    with left, st.container(key="card_czas"):
        tl, bucket = wc.timeline(df, start, end)
        fig = px.bar(tl, x="przedzial", y="liczba", color="kategoria",
                     category_orders={"kategoria": wc.SEVERITY_ORDER},
                     color_discrete_map=SEVERITY_COLORS,
                     labels={"przedzial": "Czas", "liczba": "Liczba alertów", "kategoria": "Poziom"},
                     title=f"Alerty w czasie (przedział: {bucket})")
        chart(fig)
    with right, st.container(key="card_mitre_kolo"):
        tac = wc.top_counts(df.dropna(subset=["mitre_taktyka"]), "mitre_taktyka", n=6)
        if tac.empty:
            st.markdown('<div class="card-title">Taktyki MITRE</div>', unsafe_allow_html=True)
            st.caption("Brak alertów z mapowaniem MITRE.")
        else:
            fig = px.pie(tac, names="mitre_taktyka", values="liczba", hole=0.72,
                         color_discrete_sequence=PASTEL, title="Taktyki MITRE")
            fig.update_traces(textinfo="none", sort=False)
            fig.add_annotation(text=f"<b>{len(tac)}</b><br>taktyki", showarrow=False,
                               font=dict(size=22, color="#ffffff"))
            chart(fig, 340, legend_bottom=True)

    left, right = st.columns([1.6, 1])
    with left, st.container(key="card_reguly"):
        tr = wc.top_rules(df).assign(kategoria=lambda d: d["poziom"].map(wc.severity_of))
        fig = px.bar(tr.iloc[::-1], x="liczba", y="regula", orientation="h", color="kategoria",
                     color_discrete_map=SEVERITY_COLORS, hover_data={"poziom": True},
                     labels={"liczba": "Liczba alertów", "regula": "", "poziom": "Poziom", "kategoria": "Poziom"},
                     title="Najczęstsze reguły")
        fig.update_layout(showlegend=False)
        chart(fig, 360)
    with right, st.container(key="card_zdarzenia"):
        st.markdown('<div class="card-title">Ostatnie ważne zdarzenia</div>', unsafe_allow_html=True)
        imp = df[df["poziom"] >= 7].head(6)
        if imp.empty:
            st.caption("Brak alertów o poziomie 7 lub wyższym.")
        items = []
        for _, r in imp.iterrows():
            color = SEVERITY_COLORS[r["kategoria"]]
            letter = "S" if "sigma" in r["grupy"] else ("!" if r["poziom"] >= 12 else "i")
            mitre = f' · {html.escape(str(r["mitre_id"]))}' if pd.notna(r["mitre_id"]) else ""
            items.append(
                f'<div class="ev"><div class="ico" style="background:{color}">{letter}</div><div>'
                f'{html.escape(r["opis"][:70])}<span class="badge" style="background:{color}">{r["poziom"]}</span>'
                f'<div class="meta">{r["czas"]:%d.%m %H:%M} · {html.escape(r["agent"])}{mitre}</div></div></div>')
        st.markdown("".join(items), unsafe_allow_html=True)

# ---------------------------------------------------------------- MITRE
elif view == "mitre":
    m = df.dropna(subset=["mitre_id"])
    if m.empty:
        st.info("Brak alertów z mapowaniem MITRE ATT&CK w wybranym zakresie.")
    else:
        left, right = st.columns(2)
        with left, st.container(key="card_techniki"):
            tech = (m.assign(technika=m["mitre_id"] + " " + m["mitre_technika"].fillna(""))
                      ["technika"].value_counts().head(10).rename_axis("technika")
                      .reset_index(name="liczba"))
            fig = px.bar(tech.iloc[::-1], x="liczba", y="technika", orientation="h",
                         labels={"liczba": "Liczba alertów", "technika": ""},
                         title="Techniki MITRE ATT&CK")
            fig.update_traces(marker_color=PINK)
            chart(fig)
        with right, st.container(key="card_taktyki"):
            tac = wc.top_counts(m, "mitre_taktyka")
            fig = px.bar(tac.iloc[::-1], x="liczba", y="mitre_taktyka", orientation="h",
                         labels={"liczba": "Liczba alertów", "mitre_taktyka": ""},
                         title="Taktyki MITRE ATT&CK")
            fig.update_traces(marker_color=PURPLE)
            chart(fig)

# ---------------------------------------------------------------- źródła ataków
elif view == "zrodla":
    ips = wc.source_ips(df)
    if ips.empty:
        st.info("Brak alertów z adresem źródłowym (data.srcip) w wybranym zakresie.")
    else:
        left, right = st.columns([2, 3])
        with left, st.container(key="card_ip"):
            fig = px.bar(ips.head(10).iloc[::-1], x="liczba", y="zrodlo_ip", orientation="h",
                         hover_data={"kraj": True, "max_poziom": True},
                         labels={"liczba": "Liczba alertów", "zrodlo_ip": "",
                                 "kraj": "Kraj", "max_poziom": "Maks. poziom"},
                         title="Adresy IP z największą liczbą alertów")
            fig.update_traces(marker_color=CYAN)
            chart(fig, 380)
        with right, st.container(key="card_ip_tabela"):
            st.markdown('<div class="card-title">Szczegóły adresów źródłowych</div>', unsafe_allow_html=True)
            show = ips.assign(ostatnio=ips["ostatnio"].dt.strftime("%d.%m %H:%M:%S"))
            st.dataframe(show, hide_index=True, width="stretch", column_config={
                "zrodlo_ip": "Adres IP", "kraj": "Kraj", "liczba": "Alerty",
                "max_poziom": "Maks. poziom", "ostatnio": "Ostatni alert"})
    left, right = st.columns([3, 2])
    with left, st.container(key="card_agenci"):
        by_agent = (df.groupby(["agent", "kategoria"], observed=False).size()
                      .rename("liczba").reset_index())
        fig = px.bar(by_agent, x="agent", y="liczba", color="kategoria",
                     category_orders={"kategoria": wc.SEVERITY_ORDER},
                     color_discrete_map=SEVERITY_COLORS,
                     labels={"agent": "Agent", "liczba": "Liczba alertów", "kategoria": "Poziom"},
                     title="Alerty według agenta")
        chart(fig, 340)
    users = wc.top_counts(df, "uzytkownik")
    if not users.empty:
        with right, st.container(key="card_konta"):
            st.markdown('<div class="card-title">Najczęściej atakowane nazwy kont</div>', unsafe_allow_html=True)
            st.dataframe(users, hide_index=True, width="stretch", column_config={
                "uzytkownik": "Konto", "liczba": "Próby"})

# ---------------------------------------------------------------- lista alertów
elif view == "lista":
    with st.container(key="card_lista"):
        q = st.text_input("Szukaj (opis, ID reguły, IP, agent, log)", "")
        lst = df
        if q:
            mask = pd.Series(False, index=df.index)
            for col in ["opis", "regula_id", "zrodlo_ip", "agent", "log", "mitre_id"]:
                mask |= df[col].astype(str).str.contains(q, case=False, na=False, regex=False)
            lst = df[mask]
        table = lst.drop(columns=["_raw", "grupy", "agent_id", "mitre_technika", "mitre_taktyka", "log"]).head(1000)
        table = table.assign(czas=table["czas"].dt.strftime("%d.%m.%Y %H:%M:%S"))
        st.caption(f"Wyświetlono {len(table)} z {len(lst)} alertów (najnowsze na górze).")
        st.dataframe(table, hide_index=True, width="stretch", height=420, column_config={
            "czas": "Czas", "agent": "Agent",
            "poziom": st.column_config.ProgressColumn("Poziom", min_value=0, max_value=15, format="%d"),
            "kategoria": "Kategoria", "regula_id": "Reguła", "opis": "Opis", "mitre_id": "MITRE",
            "zrodlo_ip": "IP źródłowe", "uzytkownik": "Konto", "kraj": "Kraj"})

        if not lst.empty:
            st.markdown('<div class="card-title">Szczegóły alertu</div>', unsafe_allow_html=True)
            options = lst.head(200).index.tolist()
            pick = st.selectbox(
                "Wybierz alert", options,
                format_func=lambda i: f"{lst.at[i, 'czas']:%d.%m %H:%M:%S} | {lst.at[i, 'agent']} | "
                                      f"{lst.at[i, 'regula_id']} | {lst.at[i, 'opis'][:80]}")
            st.json(lst.at[pick, "_raw"], expanded=False)

# ---------------------------------------------------------------- wykrycia ML
elif view == "ml":
    with st.container(key="card_ml"):
        if ml.empty:
            st.info(
                "Brak alertów z modelu uczenia maszynowego. Po integracji model będzie zapisywał "
                "wyniki do logu odczytywanego przez agenta Wazuh, a reguły z grupy `ml_detection` "
                "pojawią się w tym widoku.")
        else:
            st.markdown(f'<div class="card-title">Wykrycia modelu ML: {len(ml)}</div>', unsafe_allow_html=True)
            tl, bucket = wc.timeline(ml, start, end)
            fig = px.bar(tl, x="przedzial", y="liczba", color="kategoria",
                         category_orders={"kategoria": wc.SEVERITY_ORDER},
                         color_discrete_map=SEVERITY_COLORS,
                         labels={"przedzial": "Czas", "liczba": "Liczba wykryć", "kategoria": "Poziom"},
                         title=f"Wykrycia ML w czasie (przedział: {bucket})")
            chart(fig)
            st.dataframe(ml.drop(columns=["_raw"]).head(500), hide_index=True, width="stretch")

# ---------------------------------------------------------------- ustawienia / informacje
elif view == "info":
    with st.container(key="card_info"):
        st.markdown('<div class="card-title">O panelu</div>', unsafe_allow_html=True)
        source = "dane demonstracyjne (DEMO=1)" if demo else f"Wazuh Indexer `{wc.IndexerConfig.from_env().url}`"
        limit = f"{wc.MAX_ALERTS:,}".replace(",", " ")
        st.markdown(
            f"- **Źródło danych:** {source}\n"
            f"- **Indeks:** `{wc.ALERTS_INDEX}`, maks. {limit} alertów na zapytanie\n"
            "- **Odświeżanie:** co 60 s albo przyciskiem „Odśwież dane”\n"
            "- **Poziomy:** niski 0–6, średni 7–11, wysoki 12–14, krytyczny 15+ (jak w Wazuh)\n"
            "- **Dostęp:** panel nasłuchuje tylko na 127.0.0.1, połączenie przez tunel SSH")
