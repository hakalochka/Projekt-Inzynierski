"""Panel wizualizacji alertów Wazuh - Asystent bezpieczeństwa (projekt inżynierski).

Uruchomienie:  streamlit run app.py
Konfiguracja:  zmienne środowiskowe WAZUH_INDEXER_URL, WAZUH_INDEXER_USER,
               WAZUH_INDEXER_PASSWORD, WAZUH_INDEXER_CA albo DEMO=1 (dane syntetyczne).
"""
from __future__ import annotations

import os

import pandas as pd
import plotly.express as px
import requests
import streamlit as st

import wazuh_client as wc

# Kolory poziomów: paleta statusów (niski = neutralny szary), zawsze z legendą/etykietą
SEVERITY_COLORS = {
    wc.SEVERITY_ORDER[0]: "#9c9c9c",
    wc.SEVERITY_ORDER[1]: "#fbb315",
    wc.SEVERITY_ORDER[2]: "#f18a59",
    wc.SEVERITY_ORDER[3]: "#dc3c3d",
}
SERIES_1 = "#257de0"
CATEGORICAL = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"]

RANGES = {"Ostatnia godzina": 1, "Ostatnie 24 godziny": 24, "Ostatnie 7 dni": 24 * 7, "Ostatnie 30 dni": 24 * 30}

st.set_page_config(page_title="Panel alertów", page_icon="🛡️", layout="wide")


def style(fig, height=340):
    fig.update_layout(height=height, margin=dict(l=10, r=10, t=90, b=10), bargap=0.25,
                      title=dict(y=0.98, yanchor="top", x=0, xanchor="left"),
                      legend=dict(orientation="h", yanchor="bottom", y=1.01, x=0, title_text=""),
                      hoverlabel=dict(namelength=-1))
    fig.update_xaxes(showgrid=False)
    fig.update_yaxes(gridwidth=0.5)
    fig.update_traces(marker_line_width=0, selector=dict(type="bar"))
    return fig


@st.cache_data(ttl=60, show_spinner="Pobieranie alertów z Wazuh Indexer...")
def load(hours: float, demo: bool):
    start, end = wc.utc_range(hours)
    if demo:
        docs = wc.demo_alerts(start, end)
        total = len(docs)
    else:
        docs, total = wc.fetch_alerts(wc.IndexerConfig.from_env(), start, end)
    return wc.to_dataframe(docs), total, start, end


# ------------------------------------------------------------------ pasek boczny
st.sidebar.title("🛡️ Asystent bezpieczeństwa")
demo = os.getenv("DEMO", "0") == "1"
range_label = st.sidebar.selectbox("Zakres czasu", list(RANGES), index=1)
if st.sidebar.button("Odśwież dane", use_container_width=True):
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

st.sidebar.divider()
st.sidebar.caption(
    "Źródło: **dane demonstracyjne**" if demo
    else f"Źródło: Wazuh Indexer `{wc.IndexerConfig.from_env().url}`")
st.sidebar.caption("Dane odświeżają się automatycznie co 60 s.")

df = df_all[df_all["agent"].isin(sel_agents) & (df_all["poziom"] >= min_level)]

# ------------------------------------------------------------------ nagłówek
st.title("Panel alertów bezpieczeństwa")
if demo:
    st.warning("Tryb demonstracyjny: dane syntetyczne, nie pochodzą z serwera Wazuh.", icon="⚠️")
local = lambda t: pd.Timestamp(t).tz_convert(wc.LOCAL_TZ).strftime("%d.%m.%Y %H:%M")
st.caption(f"{range_label}: {local(start)} – {local(end)}")
if total > len(df_all):
    st.info(f"W zakresie jest {total:,} alertów; analizowane jest {len(df_all):,} najnowszych.".replace(",", " "))

# ------------------------------------------------------------------ wskaźniki
c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Alerty", f"{len(df):,}".replace(",", " "))
c2.metric("Średnie (7–11)", int((df["kategoria"] == wc.SEVERITY_ORDER[1]).sum()))
c3.metric("Wysokie i krytyczne (12+)", int((df["poziom"] >= 12).sum()))
c4.metric("Aktywni agenci", df["agent"].nunique())
c5.metric("Unikalne IP źródłowe", df["zrodlo_ip"].nunique())

if df.empty:
    st.info("Brak alertów dla wybranych filtrów.")
    st.stop()

tab_przeglad, tab_mitre, tab_zrodla, tab_lista, tab_ml = st.tabs(
    ["Przegląd", "MITRE ATT&CK", "Źródła ataków", "Lista alertów", "Wykrycia ML"])

# ------------------------------------------------------------------ przegląd
with tab_przeglad:
    tl, bucket = wc.timeline(df, start, end)
    fig = px.bar(tl, x="przedzial", y="liczba", color="kategoria",
                 category_orders={"kategoria": wc.SEVERITY_ORDER},
                 color_discrete_map=SEVERITY_COLORS,
                 labels={"przedzial": "Czas", "liczba": "Liczba alertów", "kategoria": "Poziom"},
                 title=f"Alerty w czasie (przedział: {bucket})")
    st.plotly_chart(style(fig), use_container_width=True)

    left, right = st.columns([3, 2])
    with left:
        tr = wc.top_rules(df)
        fig = px.bar(tr.iloc[::-1], x="liczba", y="regula", orientation="h",
                     hover_data={"poziom": True},
                     labels={"liczba": "Liczba alertów", "regula": "", "poziom": "Poziom"},
                     title="Najczęstsze reguły")
        fig.update_traces(marker_color=SERIES_1)
        st.plotly_chart(style(fig, 380), use_container_width=True)
    with right:
        by_agent = (df.groupby(["agent", "kategoria"], observed=False).size()
                      .rename("liczba").reset_index())
        fig = px.bar(by_agent, x="agent", y="liczba", color="kategoria",
                     category_orders={"kategoria": wc.SEVERITY_ORDER},
                     color_discrete_map=SEVERITY_COLORS,
                     labels={"agent": "Agent", "liczba": "Liczba alertów", "kategoria": "Poziom"},
                     title="Alerty według agenta")
        st.plotly_chart(style(fig, 380), use_container_width=True)

# ------------------------------------------------------------------ MITRE
with tab_mitre:
    m = df.dropna(subset=["mitre_id"])
    if m.empty:
        st.info("Brak alertów z mapowaniem MITRE ATT&CK w wybranym zakresie.")
    else:
        left, right = st.columns(2)
        with left:
            tech = (m.assign(technika=m["mitre_id"] + " " + m["mitre_technika"].fillna(""))
                      ["technika"].value_counts().head(10).rename_axis("technika")
                      .reset_index(name="liczba"))
            fig = px.bar(tech.iloc[::-1], x="liczba", y="technika", orientation="h",
                         labels={"liczba": "Liczba alertów", "technika": ""},
                         title="Techniki MITRE ATT&CK")
            fig.update_traces(marker_color=SERIES_1)
            st.plotly_chart(style(fig), use_container_width=True)
        with right:
            tac = wc.top_counts(m, "mitre_taktyka")
            fig = px.bar(tac.iloc[::-1], x="liczba", y="mitre_taktyka", orientation="h",
                         labels={"liczba": "Liczba alertów", "mitre_taktyka": ""},
                         title="Taktyki MITRE ATT&CK")
            fig.update_traces(marker_color=SERIES_1)
            st.plotly_chart(style(fig), use_container_width=True)

# ------------------------------------------------------------------ źródła ataków
with tab_zrodla:
    ips = wc.source_ips(df)
    if ips.empty:
        st.info("Brak alertów z adresem źródłowym (data.srcip) w wybranym zakresie.")
    else:
        left, right = st.columns([2, 3])
        with left:
            fig = px.bar(ips.head(10).iloc[::-1], x="liczba", y="zrodlo_ip", orientation="h",
                         hover_data={"kraj": True, "max_poziom": True},
                         labels={"liczba": "Liczba alertów", "zrodlo_ip": "",
                                 "kraj": "Kraj", "max_poziom": "Maks. poziom"},
                         title="Adresy IP z największą liczbą alertów")
            fig.update_traces(marker_color=SERIES_1)
            st.plotly_chart(style(fig, 380), use_container_width=True)
        with right:
            st.markdown("**Szczegóły adresów źródłowych**")
            show = ips.assign(ostatnio=ips["ostatnio"].dt.strftime("%d.%m %H:%M:%S"))
            st.dataframe(show, hide_index=True, use_container_width=True, column_config={
                "zrodlo_ip": "Adres IP", "kraj": "Kraj", "liczba": "Alerty",
                "max_poziom": "Maks. poziom", "ostatnio": "Ostatni alert"})
        users = wc.top_counts(df, "uzytkownik")
        if not users.empty:
            st.markdown("**Najczęściej atakowane nazwy kont**")
            st.dataframe(users, hide_index=True, column_config={
                "uzytkownik": "Konto", "liczba": "Próby"})

# ------------------------------------------------------------------ lista alertów
with tab_lista:
    q = st.text_input("Szukaj (opis, ID reguły, IP, agent, log)", "")
    lst = df
    if q:
        mask = pd.Series(False, index=df.index)
        for col in ["opis", "regula_id", "zrodlo_ip", "agent", "log", "mitre_id"]:
            mask |= df[col].astype(str).str.contains(q, case=False, na=False, regex=False)
        lst = df[mask]
    view = lst.drop(columns=["_raw", "grupy", "agent_id", "mitre_technika", "mitre_taktyka", "log"]).head(1000)
    view = view.assign(czas=view["czas"].dt.strftime("%d.%m.%Y %H:%M:%S"))
    st.caption(f"Wyświetlono {len(view)} z {len(lst)} alertów (najnowsze na górze).")
    st.dataframe(view, hide_index=True, use_container_width=True, height=420, column_config={
        "czas": "Czas", "agent": "Agent",
        "poziom": st.column_config.ProgressColumn("Poziom", min_value=0, max_value=15, format="%d"),
        "kategoria": "Kategoria", "regula_id": "Reguła", "opis": "Opis", "mitre_id": "MITRE",
        "zrodlo_ip": "IP źródłowe", "uzytkownik": "Konto", "kraj": "Kraj"})

    if not lst.empty:
        st.markdown("**Szczegóły alertu**")
        options = lst.head(200).index.tolist()
        pick = st.selectbox(
            "Wybierz alert", options,
            format_func=lambda i: f"{lst.at[i, 'czas']:%d.%m %H:%M:%S} | {lst.at[i, 'agent']} | "
                                  f"{lst.at[i, 'regula_id']} | {lst.at[i, 'opis'][:80]}")
        st.json(lst.at[pick, "_raw"], expanded=False)

# ------------------------------------------------------------------ wykrycia ML
with tab_ml:
    ml = wc.ml_alerts(df)
    if ml.empty:
        st.info(
            "Brak alertów z modelu uczenia maszynowego. Po integracji model będzie zapisywał "
            "wyniki do logu odczytywanego przez agenta Wazuh, a reguły z grupy `ml_detection` "
            "pojawią się w tej zakładce.")
    else:
        st.metric("Wykrycia modelu ML", len(ml))
        tl, bucket = wc.timeline(ml, start, end)
        fig = px.bar(tl, x="przedzial", y="liczba", color="kategoria",
                     category_orders={"kategoria": wc.SEVERITY_ORDER},
                     color_discrete_map=SEVERITY_COLORS,
                     labels={"przedzial": "Czas", "liczba": "Liczba wykryć", "kategoria": "Poziom"},
                     title=f"Wykrycia ML w czasie (przedział: {bucket})")
        st.plotly_chart(style(fig), use_container_width=True)
        st.dataframe(ml.drop(columns=["_raw"]).head(500), hide_index=True, use_container_width=True)
