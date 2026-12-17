# Panel do wizualizacji alertów z Wazuha

Panel został opracowany z wykorzystaniem biblioteki Streamlit w ramach projektu inżynierskiego. Aplikacja łączy się z Wazuh Indexerem, pobiera zgromadzone alerty i prezentuje je w formie wykresów oraz tabel. Jej celem jest ułatwienie monitorowania zdarzeń bezpieczeństwa poprzez przejrzyste przedstawienie alertów i ich najważniejszych parametrów w jednym interfejsie.

## Co jest w panelu

Na górze są podstawowe liczby: ile jest alertów, ile z nich ma poziom średni i wysoki, ilu agentów jest aktywnych i z ilu różnych adresów IP przychodziły alerty.

Niżej są zakładki:

- **Przegląd** – wykres alertów w czasie z podziałem na poziomy, reguły, które odpalały się najczęściej, i alerty dla każdego agenta.
- **MITRE ATT&CK** – techniki i taktyki, które pojawiały się najczęściej.
- **Źródła ataków** – adresy IP z największą liczbą alertów, do tego kraj, najwyższy poziom alertu i konta, na które najczęściej próbowano się zalogować.
- **Lista alertów** – można wyszukiwać alerty i otworzyć cały dokument alertu w JSON.
- **Wykrycia ML** – alerty z reguł z grupy `ml_detection`.

W pasku bocznym można ustawić zakres czasu, wybrać agentów i minimalny poziom reguły. Dane odświeżają się co 60 sekund.

## Pliki

- `app.py` – sam interfejs
- `wazuh_client.py` – zapytania do indexera, obróbka danych i generowanie danych demo
- `requirements.txt` – potrzebne biblioteki
- `panel.env.example` – przykładowa konfiguracja połączenia (bez hasła)
- `start_panel.sh` – skrypt do uruchomienia panelu na serwerze

## Jak uruchomić lokalnie (tryb demo)

Jeśli nie ma dostępu do serwera, można odpalić panel na danych testowych. Na Windowsie w PowerShellu, w folderze `dashboard`:

```powershell
py -m pip install -r requirements.txt
$env:DEMO="1"
py -m streamlit run app.py
```

Panel będzie pod adresem http://localhost:8501. Dane w tym trybie są wygenerowane, a adresy IP są z zakresów dokumentacyjnych z RFC 5737, więc to nie są prawdziwe adresy.

## Jak uruchomić na serwerze SIEM

Panel działa lokalnie na adresie 127.0.0.1, a dostęp do niego jest możliwy przez tunel SSH. Dzięki temu nie ma potrzeby udostępniania dodatkowych portów, a port 9200 indexera pozostaje zamknięty z zewnątrz.

1. Skopiować folder `dashboard` na serwer.
2. Zainstalować środowisko:
   ```bash
   sudo apt install -y python3-venv
   python3 -m venv ~/panel-venv
   source ~/panel-venv/bin/activate
   pip install -r ~/Projekt-Inzynierski/dashboard/requirements.txt
   ```
3. Zrobić plik z danymi do logowania. Hasło użytkownika `admin` jest w `wazuh-passwords.txt`.
   ```bash
   cp ~/Projekt-Inzynierski/dashboard/panel.env.example ~/.panel.env
   nano ~/.panel.env          # tu wpisać hasło
   chmod 600 ~/.panel.env
   ```
4. Sprawdzić, czy jest połączenie z indexerem:
   ```bash
   set -a; source ~/.panel.env; set +a
   curl -sk -u "$WAZUH_INDEXER_USER:$WAZUH_INDEXER_PASSWORD" "$WAZUH_INDEXER_URL/wazuh-alerts-4.x-*/_count"
   ```
   Jeśli wszystko działa, wraca JSON z liczbą alertów (`"count": ...`).
5. Uruchomić panel:
   ```bash
   ~/Projekt-Inzynierski/dashboard/start_panel.sh
   ```
6. Na swoim komputerze otworzyć tunel w nowym oknie PowerShella i wejść na http://localhost:8501:
   ```powershell
   ssh -i klucz-siem.pem -L 8501:localhost:8501 ubuntu@<publiczne-IP-serwera>
   ```

## Bezpieczeństwo

- Hasła nie ma w kodzie ani w repozytorium, jest tylko w pliku `~/.panel.env` na serwerze.
- Panel słucha tylko na `127.0.0.1`, więc da się do niego wejść wyłącznie przez tunel SSH.
- Certyfikat indexera jest samopodpisany i domyślnie panel go nie weryfikuje. Żeby włączyć weryfikację, trzeba skopiować `/etc/wazuh-indexer/certs/root-ca.pem` do katalogu domowego i ustawić zmienną `WAZUH_INDEXER_CA`.