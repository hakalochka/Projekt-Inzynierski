from __future__ import annotations

import base64
import html
import io
import datetime as dt
import json
import os
from pathlib import Path

import pandas as pd
import plotly.express as px
import requests
import streamlit as st
from PIL import Image, ImageFilter

import wazuh_client as wc

try:
    from streamlit_autorefresh import st_autorefresh
    _AUTO = True
except Exception:
    _AUTO = False


GREEN, CYAN, YELLOW, PURPLE, PINK = "#B6E8B2", "#3FBFE0", "#F2C46D", "#9770E8", "#FF60D0"   # żółty jak na tarczy 3D
SEVERITY_COLORS = {
    wc.SEVERITY_ORDER[0]: CYAN,
    wc.SEVERITY_ORDER[1]: YELLOW,
    wc.SEVERITY_ORDER[2]: PURPLE,
    wc.SEVERITY_ORDER[3]: PINK,
}
PASTEL = [PINK, PURPLE, CYAN, YELLOW, GREEN, "#C9B8F5"]   # ostatni zamiast białego (na białej karcie byłby niewidoczny)
TEXT_DARK = "#3b2a6e"
INK = "#1c1a24"          # czarny tekst na białych kartach
MUTED = "#6e6a7c"        # szary tekst pomocniczy
CARD_BG = "linear-gradient(135deg, #ffffff 0%, #fbe6f5 55%, #e2dcfd 100%)"   # biało-różowo-lawendowy gradient kart          

RANGES = {"Ostatnia godzina": 1, "Ostatnie 24 godziny": 24, "Ostatnie 7 dni": 24 * 7, "Ostatnie 30 dni": 24 * 30}
ICONS = Path(__file__).parent / "icons"

VIEWS = {
    "przeglad": ("Przegląd", "icons8-bar-chart-64.png"),
    "mitre": ("MITRE ATT&CK", "icons8-target-64.png"),
    "zrodla": ("Źródła ataków", "icons8-globe-64.png"),
    "lista": ("Lista alertów", "icons8-document-64.png"),
    "ml": ("Wykrycia ML", "icons8-robot-64.png"),
}

LOGO = "shield_3d.png"   # kolorowa tarcza 3D w folderze icons
st.set_page_config(page_title="Panel alertów", page_icon=str(ICONS / LOGO), layout="wide")


@st.cache_data
def icon_image(name: str, white: bool = True, bold: int = 0) -> Image.Image | None:
    """Wczytuje ikonę z folderu icons; white=True maluje ją na biało, False na czarno (przezroczystość zostaje)."""
    path = ICONS / name
    if not path.exists():
        return None
    img = Image.open(path).convert("RGBA")
    v = 255 if white else 28
    alpha = img.getchannel("A")
    if bold:                                    # pogrubienie kresek ikony
        alpha = alpha.filter(ImageFilter.MaxFilter(bold))
    c = Image.new("L", img.size, v)
    img = Image.merge("RGBA", (c, c, Image.new("L", img.size, 255 if white else 36), alpha))
    return img


@st.cache_data
def file_b64(name: str) -> str:
    """Obrazek z folderu icons bez zmiany kolorów (np. tarcza 3D)."""
    path = ICONS / name
    return base64.b64encode(path.read_bytes()).decode() if path.exists() else ""


@st.cache_data
def icon_b64(name: str, white: bool = True, bold: int = 0) -> str:
    img = icon_image(name, white, bold)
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
.head {{color: #ffffff;}}
.head .title {{font-size: clamp(36px, 5.5vw, 68px); font-weight: 600; line-height: 1.05; color: #ffffff;}}
.head .pills {{display: flex; flex-wrap: wrap; gap: 8px;}}
#MainMenu, [data-testid="stMainMenu"], [data-testid="stToolbarActions"], [data-testid="stAppDeployButton"] {{display: none;}}
/* przycisk do ponownego otwarcia paska bocznego */
[data-testid="stExpandSidebarButton"], [data-testid="stSidebarCollapsedControl"] {{display: flex !important; visibility: visible !important;
    background: rgba(255,255,255,.25); border-radius: 10px;}}
[data-testid="stExpandSidebarButton"] *, [data-testid="stSidebarCollapsedControl"] * {{color: #ffffff !important;}}
.kpis {{display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 16px; margin: 18px 0 8px;}}
@media (max-width: 640px) {{
  .block-container {{padding-left: 1rem; padding-right: 1rem;}}
  .kpi .v {{font-size: 28px;}}
}}
.stApp {{background: linear-gradient(120deg, #8e86cf 0%, #a596d4 40%, #d4a6c8 80%, #eab3c6 100%) fixed;}}
[data-testid="stHeader"] {{background: transparent;}}
.block-container {{padding-top: 2.2rem;}}

/* pasek boczny: biała karta z gradientem, czarny tekst (jak w inspiracji) */
[data-testid="stSidebar"] {{background: {CARD_BG}; border-right: 0; border-radius: 0 28px 28px 0;
    box-shadow: 0 10px 40px rgba(60,30,120,.18);}}
[data-testid="stSidebar"] * {{color: {INK};}}
[data-testid="stSidebarHeader"] {{padding-bottom: 0;}}
[data-testid="stSidebarUserContent"] {{container-type: inline-size;}}
.brand {{display: flex; align-items: center; justify-content: space-between; gap: 6px; padding: 0 0 0 4px; margin: -20px 0 16px;}}
.brand .bt {{font-size: clamp(17px, 10cqw, 28px); font-weight: 700; line-height: 1.02; letter-spacing: -0.3px; color: {INK}; min-width: 0;}}
.brand img {{width: clamp(44px, 24cqw, 76px); height: auto; flex: none; filter: drop-shadow(0 6px 12px rgba(120,60,200,.25));}}
[class*="st-key-nav_"] button p {{white-space: nowrap; overflow: hidden; text-overflow: ellipsis;}}
.sec {{font-size: 12px; color: {MUTED} !important; margin: 4px 0 2px 6px;}}
[data-testid="stSidebar"] [data-testid="stCaptionContainer"] p {{color: {MUTED} !important;}}
[data-testid="stSidebar"] [data-baseweb="select"] > div {{background: #ffffff !important;
    border: 1px solid #e6e1ef !important; border-radius: 12px;}}
[data-testid="stSidebar"] [data-baseweb="select"] *, [data-testid="stSidebar"] [data-baseweb="select"] input {{
    color: {INK} !important; -webkit-text-fill-color: {INK} !important;}}
[data-testid="stSidebar"] [data-testid="stWidgetLabel"] * {{color: {INK} !important; font-weight: 500;}}
[data-baseweb="tag"] {{background: {GREEN} !important; border-radius: 999px !important;}}
[data-baseweb="tag"] span, [data-testid="stSidebar"] [data-baseweb="select"] [data-baseweb="tag"] span {{color: {TEXT_DARK} !important; font-weight: 600;}}

/* przyciski nawigacji: bez ramki, aktywny = czarna pigułka */
[class*="st-key-nav_"] button {{background-color: transparent; border: 0; box-shadow: none;
    border-radius: 14px; justify-content: flex-start; padding-left: 62px; min-height: 52px;
    background-repeat: no-repeat; background-position: 16px center; background-size: 32px;}}
[class*="st-key-nav_"] button > div, [class*="st-key-nav_"] button [data-testid="stMarkdownContainer"] {{
    justify-content: flex-start; text-align: left; width: 100%;}}
[class*="st-key-nav_"] button:hover {{background-color: rgba(151,112,232,.12); border: 0;}}
[class*="st-key-nav_"] button p {{color: {INK}; font-size: 17px; font-weight: 500;}}
.st-key-odswiez button {{background: linear-gradient(90deg, {PURPLE}, {PINK}); border: 0; border-radius: 999px;}}
.st-key-odswiez button p {{color: #ffffff !important; font-weight: 600;}}

/* białe karty (st.container z key zaczynającym się od "card") */
[class*="st-key-card"] {{background: {CARD_BG}; border: 1px solid rgba(255,255,255,.95);
    border-radius: 22px; padding: 18px 20px; backdrop-filter: blur(16px);
    box-shadow: 0 10px 30px rgba(60,30,120,.15); color: {INK};}}
.card-title {{font-weight: 600; font-size: 16px; margin-bottom: 2px; color: {INK};}}
[class*="st-key-card"] p, [class*="st-key-card"] span, [class*="st-key-card"] label,
[class*="st-key-card"] div, [class*="st-key-card"] summary {{color: {INK};}}
[class*="st-key-card"] [data-testid="stCaptionContainer"] p {{color: {MUTED} !important;}}
[class*="st-key-card"] input, [class*="st-key-card"] [data-baseweb="select"] > div {{background: #ffffff !important;
    color: {INK} !important; border-radius: 12px;}}
[class*="st-key-card"] input {{caret-color: {INK};}}

/* kafelki z liczbami */
.kpi {{background: {CARD_BG}; border: 1px solid rgba(255,255,255,.95); border-top: 4px solid;
    border-radius: 20px; padding: 16px 20px; backdrop-filter: blur(16px); height: 100%;
    box-shadow: 0 10px 30px rgba(60,30,120,.15);}}
.kpi .t {{font-size: 13px; color: {MUTED};}}
.kpi .v {{font-size: clamp(26px, 2.6vw, 34px); font-weight: 600; line-height: 1.2; color: {INK};}}
.kpi .s {{font-size: 12.5px; color: {MUTED};}}

[data-testid="stExpander"] details {{background: #ffffff; border: 1px solid #ece8f3; border-radius: 16px;}}
[data-testid="stCode"] pre {{background: #f6f4fa !important; border-radius: 12px;}}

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
.thr {{display: flex; align-items: center; gap: 12px; padding: 13px 0; border-bottom: 1px solid #eeebf3; font-size: 15px; color: {INK};}}
.thr:last-child {{border-bottom: 0;}}
.thr .dot {{width: 10px; height: 10px; margin: 0; flex: none;}}
.thr .name {{flex: 1; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;}}
.thr .cnt {{font-weight: 600; font-size: 16px;}}
/* status systemu w pasku bocznym */
.status {{background: rgba(255,255,255,.75); border: 1px solid #ece8f3; border-radius: 16px;
    padding: 12px 14px; font-size: 13px; line-height: 2;}}
/* pasek powiadomień o alertach wysokich/krytycznych */
.alert-banner {{background: linear-gradient(90deg, #ffe3f1, #ffd0e6); border: 1px solid #f3a9cf;
    color: #8a1f55; border-radius: 16px; padding: 12px 16px; font-size: 14px; margin-bottom: 14px;
    box-shadow: 0 6px 18px rgba(240,80,150,.15);}}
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
                      font=dict(color=INK), barcornerradius=5,
                      legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0, title_text=""),
                      hoverlabel=dict(namelength=-1))
    if legend_bottom:
        fig.update_layout(legend=dict(orientation="h", yanchor="top", y=-0.02, x=0.5, xanchor="center"))
    elif fig.layout.showlegend is not False and len(fig.data) > 1:
        fig.update_layout(margin=dict(l=10, r=10, t=40, b=10))
    fig.update_xaxes(showgrid=False, linecolor="rgba(0,0,0,.15)")
    fig.update_yaxes(gridcolor="rgba(0,0,0,.07)", gridwidth=0.5, zeroline=False)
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


@st.cache_data(ttl=60, show_spinner="Pobieranie alertów z Wazuh Indexer...")
def load_zakres(start_iso: str, end_iso: str, demo: bool):
    start = pd.Timestamp(start_iso).to_pydatetime()
    end = pd.Timestamp(end_iso).to_pydatetime()
    if demo:
        docs = wc.demo_alerts(start, end)
        total = len(docs)
    else:
        docs, total = wc.fetch_alerts(wc.IndexerConfig.from_env(), start, end)
    return wc.to_dataframe(docs), total, start, end


# ---------------------------------------------------------------- pasek boczny: logo i nawigacja
logo = file_b64(LOGO)
st.sidebar.markdown(f'<div class="brand"><div class="bt">Asystent<br>bezpieczeństwa</div>'
                    + (f'<img src="data:image/png;base64,{logo}">' if logo else "") + "</div>",
                    unsafe_allow_html=True)
st.sidebar.markdown('<div class="sec">Menu</div>', unsafe_allow_html=True)

if "view" not in st.session_state:
    st.session_state.view = "przeglad"

nav_css = []
for key, (label, icon) in VIEWS.items():
    active = st.session_state.view == key
    b64 = icon_b64(icon, white=active)
    rule = f".st-key-nav_{key} button {{background-image: url(data:image/png;base64,{b64});"
    if active:
        # aktywny przycisk: gradient jak na tarczy 3D (fiolet -> róż -> złoty)
        rule += (f" background-image: url(data:image/png;base64,{b64}), linear-gradient(110deg, {PURPLE} 0%, {PINK} 70%, {YELLOW} 115%) !important;"
                 f" background-size: 32px, 100% 100% !important; background-position: 16px center, 0 0 !important;"
                 f" box-shadow: 0 6px 18px rgba(151,112,232,.35);}}"
                 f" .st-key-nav_{key} button p {{color: #ffffff !important; font-weight: 600;}}")
    else:
        rule += "}"
    nav_css.append(rule)
    if st.sidebar.button(label, key=f"nav_{key}", width="stretch"):
        st.session_state.view = key
        st.rerun()
st.sidebar.markdown(f"<style>{' '.join(nav_css)}</style>", unsafe_allow_html=True)

# ---------------------------------------------------------------- pasek boczny: filtry
st.sidebar.markdown('<div class="sec" style="margin-top:14px">Filtry</div>', unsafe_allow_html=True)
demo = os.getenv("DEMO", "0") == "1"
range_label = st.sidebar.selectbox("Zakres czasu", list(RANGES) + ["Własny zakres…"], index=1)

custom = None
if range_label == "Własny zakres…":
    teraz = pd.Timestamp.now(tz=wc.LOCAL_TZ)
    d_od = st.sidebar.date_input("Od – data", value=(teraz - pd.Timedelta(days=1)).date(), key="d_od")
    t_od = st.sidebar.time_input("Od – godzina", value=dt.time(0, 0), key="t_od")
    d_do = st.sidebar.date_input("Do – data", value=teraz.date(), key="d_do")
    t_do = st.sidebar.time_input("Do – godzina", value=teraz.floor("min").time(), key="t_do")
    c_start = pd.Timestamp(f"{d_od} {t_od}", tz=wc.LOCAL_TZ).tz_convert("UTC")
    c_end = pd.Timestamp(f"{d_do} {t_do}", tz=wc.LOCAL_TZ).tz_convert("UTC")
    custom = (c_start.isoformat(), c_end.isoformat())

if st.sidebar.button("Odśwież dane", key="odswiez", width="stretch"):
    load.clear()
    load_zakres.clear()

try:
    if custom is not None:
        if custom[1] <= custom[0]:
            st.sidebar.error("„Do” musi być późniejsze niż „Od”.")
            st.stop()
        df_all, total, start, end = load_zakres(custom[0], custom[1], demo)
    else:
        df_all, total, start, end = load(RANGES[range_label], demo)
except requests.exceptions.RequestException as e:
    st.error("Nie udało się połączyć z Wazuh Indexer. Sprawdź adres, login i hasło "
             "(zmienne WAZUH_INDEXER_*) oraz czy usługa wazuh-indexer działa.")
    st.code(str(e))
    st.stop()

agents = sorted(df_all["agent"].unique()) if not df_all.empty else []
sel_agents = st.sidebar.multiselect("Agenci", agents, default=agents)
min_level = st.sidebar.slider("Minimalny poziom reguły", 0, 15, 0)
powiadomienia = st.sidebar.toggle("Powiadomienia o alertach", value=True,
    help="Wyskakujące powiadomienie przy nowym alercie wysokim lub krytycznym (poziom 12+).")
if powiadomienia and _AUTO:
    st_autorefresh(interval=60000, key="auto_powiadom")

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
st.sidebar.caption("Odświeżanie co 60\u00a0s.")

# ---------------------------------------------------------------- nagłówek
local = lambda t: pd.Timestamp(t).tz_convert(wc.LOCAL_TZ).strftime("%d.%m.%Y %H:%M")
status = "Tryb demo: dane syntetyczne" if demo else f"Wazuh połączony · {len(agents)} agentów"
st.markdown(f'<div class="head"><div><div class="title">Panel alertów bezpieczeństwa</div>'
            f'<div style="opacity:.8">{range_label}: {local(start)} – {local(end)}</div></div></div>',
            unsafe_allow_html=True)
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

# ---------------------------------------------------------------- powiadomienia o alertach
if powiadomienia:
    wazne = df[df["poziom"] >= 12].sort_values("czas")
    baseline = st.session_state.get("ostatnie_powiadom")
    if baseline is None:
        st.session_state["ostatnie_powiadom"] = (
            wazne["czas"].max() if not wazne.empty else pd.Timestamp.now(tz=wc.LOCAL_TZ))
    else:
        nowe = wazne[wazne["czas"] > baseline]
        for _, r in nowe.tail(5).iterrows():
            st.toast(f"{str(r['opis'])[:70]} · poziom {int(r['poziom'])} · {r['agent']}")
        if not nowe.empty:
            st.session_state["ostatnie_powiadom"] = nowe["czas"].max()
    if not wazne.empty:
        ost = wazne.iloc[-1]
        st.markdown(
            f'<div class="alert-banner"><b>{len(wazne)}</b> alertów wysokich/krytycznych w tym zakresie. '
            f'Najnowszy: {html.escape(str(ost["opis"])[:80])} '
            f'(poziom {int(ost["poziom"])}, {html.escape(str(ost["agent"]))})</div>',
            unsafe_allow_html=True)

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
            fig.update_traces(textinfo="none", sort=False, marker_line_color="#ffffff", marker_line_width=2)
            fig.add_annotation(text=f"<b>{len(tac)}</b><br>taktyki", showarrow=False,
                               font=dict(size=22, color=INK))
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
        st.markdown('<div class="card-title">Najważniejsze zagrożenia</div>', unsafe_allow_html=True)
        imp = df[df["poziom"] >= 7]
        if imp.empty:
            st.caption("Brak alertów o poziomie 7 lub wyższym.")
        else:
            top = imp["opis"].value_counts().head(6)
            rows = "".join(
                f'<div class="thr"><span class="dot" style="background:{PASTEL[i % len(PASTEL)]}"></span>'
                f'<span class="name">{html.escape(str(opis)[:55])}</span><span class="cnt">{cnt}</span></div>'
                for i, (opis, cnt) in enumerate(top.items()))
            st.markdown(f'<div class="thr-list">{rows}</div>', unsafe_allow_html=True)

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
            with st.expander("Pełny log alertu"):
                st.code(json.dumps(lst.at[pick, "_raw"], indent=2, ensure_ascii=False, default=str), language="json")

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
