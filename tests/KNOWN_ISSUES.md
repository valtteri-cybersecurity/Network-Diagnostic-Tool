# Tuotantokoodin tunnetut ongelmat

Tiedosto kokoaa jäljellä olevat rajaukset ja historialliset korjausmerkinnät.
Korjausmerkintöjen testit kuvaavat korjattua käyttäytymistä. Avoimen ongelman
tilaa muutetaan vasta, kun korjaus on todennettu.

Prioriteetit: P2 = normaalikäytön virheellinen tai puutteellinen raportointi,
P3 = virheellisen tai poikkeavan syötteen validointipuute. Ei havaittuja P0/P1-ongelmia.
Avoimia numeroituja ongelmia ei tällä hetkellä ole. Jäljellä olevat rajaukset on kuvattu
tiedoston lopussa.

## Vaihe 14C.8: Yksinkertaisen Pythonin refaktorointi

- Kaikki regex-toteutukset (30 käännettyä lauseketta, 2 suoraa `re`-kutsua, 84 pytestin
  `match=`-argumenttia ja yksi käsin tehty regex-escape) on korvattu merkkijonometodeilla,
  merkkijoukkotarkistuksilla ja tavallisilla vertailuilla. Kielletyt rakenteet (66 ternarya,
  248 lambdaa, 142 comprehensionia, 62 generator expressionia) on poistettu.
- Toiminnallinen vastaavuus todennettiin ajamalla uusi testisarja lähtöcommitin
  tuotantokoodia vastaan (kaikki käyttäytymistestit läpäisivät) sekä noin 120 000 syötteen
  erotestillä vanhaa ja uutta toteutusta vastaan. Uusia toiminnallisia virheitä ei löytynyt.
- Pysyvä valvonta: `tests/architecture/test_architecture.py`:n AST-tyylitestit. Rajoitus: staattinen
  tarkistus ei näe ajonaikaisesti muodostettuja nimiä (esimerkiksi `getattr` tai
  merkkijonoista koottu moduulinimi) eikä tarkista standardikirjaston tai riippuvuuksien
  sisäistä regexin käyttöä (esimerkiksi `fnmatch`/`Path.glob` testeissä), mikä on sallittua.
- Asennetun wheelin testikopiossa ei ole `.github/scripts`-hakemistoa, joten apuskriptit
  tarkistetaan vain repositoriossa ajettaessa (tavallinen ja coverage-CI-ajo).
- Paikallisesti oli saatavilla vain Python 3.12; 3.11, 3.13 ja 3.14 todennetaan etä-CI:ssä.

## Vaihe 14C.7: CI-korjaukset ja hyväksyntä

- IPv4-mapped IPv6 -osoitteen kovakoodattu tekstiodotus on korjattu vertaamaan
  sekä osoitteen arvoa että käytössä olevan standardikirjaston `str()`-normalisointia.
  Perhe 6 ja prefiksi säilyvät. Python 3.11.13 / 3.12.11 ja uudemmat voivat
  käyttää pistemuotoista loppuosaa; vanhan korjausversion heksamuoto ei ole vientitakuu.
- Molempien iproute2-JSON-parserien yhteinen enimmäissyvyys on 32 (ylätason lista = 1).
  Iteratiivinen ennakkotarkistus huomioi merkkijonot ja escapet. Syntaksi validoidaan
  edelleen `json.loads()`-kutsulla. Myös tuntemattomien kenttien syvyys rajataan.
  Todellisessa Mint 22.3 -vertailussa molempien tulosteiden syvyys oli 4.
- Liian pitkä resolvectl-liitäntäindeksi antaa hallitun `parsing_failed`-syyn;
  resolv.conf-osatulokset säilyvät. DNS-kyselyn osoitekentän kontrollimerkit näytetään
  CLI:ssä escape-muodossa, myös standardikirjaston hyväksymän IPv6 scope -tekstin osalta.
- Kaksi jaettua `time.monotonic`-mockausta rajattiin Command Runnerin omaan
  moduuliviittaukseen. Myös resoluutiotestien stat/lstat-mockit rajattiin Runnerin
  omaan os-viittaukseen. Pytestin ja muiden moduulien kello tai tiedostometadata
  eivät enää vaihdu niiden mukana.
- Kaikki 12 kokonaisuutta on toteutettu; yhteiskäyttö ja paikallinen pyyntö
  testataan tiedostossa `tests/integration/test_collection_acceptance.py`. Oletusvalinnat säilyvät.
- Järjestelmätieto on tarkoituksella vain Python-mallissa, myös v2-viennin ulkopuolella
  (14C.2:n dokumentoitu päätös). Analyysimoottorin on käytettävä muistimallia;
  vientiin lisääminen vaatii erillisen skeema- ja tietosuojapäätöksen.
- Paikallinen tekninen hyväksyntä ei hyväksy etä-CI:tä. Korjauscommitin vihreä
  Python 3.11–3.14 -ajo sekä Ubuntu 24.04:n ja Debian 13:n todellinen hyväksyntä
  ovat vielä pakollisia.

## Korjattu (vaihe 13): Virheellinen tavu komentotulosteessa kaatoi ohjelman (P2)

`run_command()` dekoodasi tulosteen tiukasti localen merkistöllä. Yksi virheellinen
UTF-8-tavu (esim. `/etc/hosts`-alias tai yhteysnimi) nosti `UnicodeDecodeError`-poikkeuksen,
jota mikään `DiagnosticError`-käsittelijä ei ottanut kiinni. Tuloste dekoodataan nyt
UTF-8:na ja virheelliset tavut korvataan merkillä U+FFFD. Testi:
`test_run_command_replaces_undecodable_output_instead_of_raising`.

## Korjattu (vaihe 13): Oletusreitin valinta `dead`- ja multipath-reiteillä (P2, entinen rajaus)

- `dead`-lipulla merkitty reitti ohitetaan, koska ydin ei käytä sitä. Testit:
  `test_select_default_route_skips_dead_route_with_lower_metric`,
  `test_select_default_route_returns_none_when_only_dead_default_routes_exist`.
- Valittu oletusreitti ilman `dev`-kenttää (multipath `nexthop`, nexthop-ryhmä `nhid`)
  tuottaa `ParsingError`-virheen. Aiemmin tilannekuva näytti liitännän, osoitteen ja
  gatewayn puuttuvina ilman virhettä, ja gateway-ping väitti, ettei reitillä ole gatewayta.
  Testit: `test_route_parsers_reject_default_route_without_single_next_hop`,
  `test_ping_gateway_reports_multipath_route_as_unsupported_instead_of_missing_gateway`,
  `test_get_routing_snapshot_records_multipath_default_route_as_error`.
  Epärealistiset testisyötteet `["default"]` ja `["default via 192.0.2.1"]` siirrettiin
  odottamaan virhettä `None`-tuloksen sijaan.

## Korjattu (vaihe 13): nmcli-parserit ohittivat tunnistamattomat rivit (P2, entinen rajaus)

`parse_nmcli_output()` ja `parse_nmcli_states()` nostavat nyt
`ParsingError("Unrecognized line in nmcli output")` ei-tyhjälle riville, jossa on väärä
kenttämäärä tai puuttuva laite tai tila. Aiemmin tuntematon tuloste raportoitiin tilana
"No connected interface detected". Testit:
`test_parse_nmcli_output_rejects_unrecognized_line_instead_of_partial_list`,
`test_parse_nmcli_states_rejects_unrecognized_line`,
`test_get_connection_status_reports_unrecognized_nmcli_output_as_error`,
`test_get_network_plugin_reports_unrecognized_output_instead_of_guessing`.
Ohitusta kuvanneet testit muutettiin testaamaan tyhjien rivien ohitusta ja tyhjien
TYPE/CONNECTION-kenttien hyväksymistä.

## Korjattu (vaihe 13): Päätteen ohjausmerkit CLI-tulosteessa (P3)

CLI näyttää komennoista ja järjestelmästä tulevan tekstin tulostumattomat merkit
(tabia lukuun ottamatta) escape-muodossa (`\x1b`). Testi:
`test_outputs_show_terminal_control_characters_as_escapes`.

## Korjattu (vaihe 13): Liian vahvat CLI-ilmoitukset (P3)

- Päävalikon tila on nyt "NetworkManager reports no connected interface" (aiemmin
  "No connected interface detected"): arvo kuvaa vain NetworkManagerin näkemystä.
- DNS-viivetesti kertoo, että viive mitattiin määritettyyn DNS-palvelimeen, joka voi
  olla paikallinen välimuisti.

## Korjattu (vaihe 10): Verkkotiedot saattoivat tulla eri oletusreiteiltä (entinen kohta 1)

`parsers.select_default_route()` valitsee yhden oletusreitin ytimen tapaan: pienimmän
metricin, jolloin puuttuva metric tulkitaan nollaksi ja tasatilanteessa valitaan ensimmäinen.
Gateway, liitäntä ja lähdeosoite luetaan kaikki tältä reitiltä. Virheellinen metric tuottaa
`ParsingError`-poikkeuksen.

Testi `test_get_ip_currently_uses_later_default_source_before_first_interface` on korvattu
testillä `test_get_ip_reads_address_from_selected_default_route`. Testit
`test_route_parsers_read_all_values_from_lowest_metric_default_route` ja
`test_select_default_route_*` epäonnistuivat alkuperäisellä toteutuksella.

## Korjattu (vaihe 10): Ulkoisesti yhdistettyä liitäntää ei tunnistettu (entinen kohta 2)

`get_network_plugin()` hyväksyy nyt tilat `connected` ja `connected (externally)`.
Testi `test_get_network_plugin_currently_ignores_externally_connected_interface` on korvattu
testillä `test_get_network_plugin_accepts_externally_connected_interface`.

## Korjattu (vaihe 10): Täydellinen pakettihävikki aikakatkaistiin

Kun vastauksia ei tullut, iputilsin oletusodotus (`-W`, 10 s) kolmen paketin jälkeen
ylitti 10 sekunnin `PING_TIMEOUT`-rajan. Täydellinen hävikki raportoitiin siksi teknisenä
`TIMEOUT`-tilana ilman tilastoja. Ping-komentoon on lisätty `-W 2`, ja aikakatkaisu säilyy
ennallaan. Testi: `test_run_ping_limits_reply_wait_below_command_timeout`.

## Korjattu (vaihe 10): Pingin ICMP-virheet ja gatewayn puuttumisen syy

`+N errors` tallennetaan nyt kenttään `PingResult.icmp_errors`. CLI ei enää väitä kohteen
jättäneen vastaamatta, kun reitittimeltä tuli virheilmoitus, kuten *Destination Host
Unreachable*. Gateway-ping erottaa puuttuvan oletusreitin oletusreitistä, jolla ei ole
gatewayta. Testit: `test_parse_ping_statistics_reports_icmp_error_count`,
`test_display_ping_report_explains_total_loss_with_icmp_errors` ja
`test_ping_gateway_distinguishes_missing_route_from_route_without_gateway`.

## Korjattu (vaihe 10): DNS-tulosten tulkinta

- `getent ahostsv6` käyttää `AI_V4MAPPED`-lippua. Pelkän IPv4:n nimelle raportoitiin siksi
  IPv6-osoitteita (`::ffff:a.b.c.d`). Testi:
  `test_ipv_check_does_not_report_ipv4_mapped_addresses_as_ipv6`.
- digin poistumiskoodi 9 (yksikään DNS-palvelin ei vastannut) nosti poikkeuksen
  `dig failed: exit code 9`. Nyt tulos on `DnsLatencyResult`, jonka tila on `TIMEOUT` tai
  `FAILED` ja `resolved=None`. Testi: `test_dns_latency_reports_no_reply_from_server_as_result`.

## Korjattu (vaihe 10): Palvelunimi väärälle protokollalle

Yksiselitteisesti vain UDP:tä tai vain TCP:tä käyttäville palveluille ei enää ehdoteta
nimeä toisella protokollalla (esim. TCP 68 tai UDP 22). Testi:
`test_analyze_open_ports_names_single_protocol_services_only_for_their_protocol`.

## Korjattu (vaihe 10): Socket-parseri ohitti tunnistamattomat rivit hiljaa

`ss -H` ei tulosta otsikkoa, joten jokaisen ei-tyhjän rivin täytyy jäsentyä. Ohitettu rivi
olisi saanut socket-määrän ja palvelulistan näyttämään täydellisiltä. Tunnistamaton rivi
tuottaa nyt `ParsingError("Unrecognized line in ss output")` -virheen, jonka CLI näyttää
hallittuna virheenä. Vaiheen 9 testi `test_main_does_not_suggest_services_for_invalid_socket_ports`
on muutettu muotoon `test_main_reports_invalid_socket_line_instead_of_partial_service_list`.

## Korjattu (vaihe 9): Porttinumeroiden aluetta ja tyyppiä ei validoitu

`analysis.analyze_open_ports()` hyväksyi portit -1, 0 ja 65536 sekä katkaisi
liukuluvun 22.9 portiksi 22. Palveluehdotus hyväksyy nyt vain portin 1–65535
kokonaislukuna tai desimaalimerkkijonona. `parsers.parse_ss_output()` ohittaa rivit,
joiden portti ei ole `*` tai 0–65535.

Regressiotestit `test_analyze_open_ports_skips_invalid_or_out_of_range_ports` ja
`test_main_does_not_suggest_services_for_invalid_socket_ports` epäonnistuivat
alkuperäisellä toteutuksella ja läpäisevät korjauksen jälkeen.

## Korjattu (vaihe 9): Mittausarvojen mielekkyyttä ei validoitu

Ping-tulosteen neljä vastaanotettua pakettia kolmesta lähetetystä, 150 prosentin
hävikki, pakettimääriin sopimaton hävikki, negatiiviset, NaN- ja äärettömät RTT-arvot
sekä järjestys, jossa min > avg tai avg > max, tuottavat nyt `ParsingError`-poikkeuksen.
`ping_target()` muuntaa sen `FAILED`-tulokseksi. Viiveluokittelijat ja RTT-vaihteluväli
nostavat `ValueError`-poikkeuksen negatiivisesta, ei-äärellisestä tai käänteisestä syötteestä.

Regressiotestit `test_ping_target_rejects_implausible_or_contradictory_statistics`,
`test_latency_classifiers_reject_negative_or_non_finite_measurements` ja
`test_analyze_jitter_rejects_reversed_negative_or_non_finite_measurements`
epäonnistuivat alkuperäisellä toteutuksella ja läpäisevät korjauksen jälkeen.

## Korjattu (vaihe 9): Osoite- ja socket-tulosteiden validointi oli puutteellinen

`dns.dns_query()` tuottaa nyt virheellisestä getent-osoitteesta tuloksen
`execution_status=FAILED` ja virheen `Invalid address in getent output`.
`network.get_ip()` ja `get_gateway()` sekä `get_nic()` nostavat `ParsingError`-poikkeuksen
virheellisestä `src`-, `via`- tai `dev`-arvosta. `parse_ss_output()` ohittaa rivit, joilla
on virheellinen osoite tai portti. Virheelliset dig-kenttien arvot tuottavat `FAILED`-tuloksen.
Tuntemattoman protokollan säilyttäminen ei edelleenkään ole virhe: suodatus tehdään
analysis-moduulissa.

Regressiotestit `test_dns_query_reports_invalid_getent_address_as_failed_result`,
`test_dns_latency_reports_invalid_field_values_as_failed_result`,
`test_route_values_are_validated_before_use`,
`test_get_ip_rejects_invalid_interface_address_output` ja
`test_main_reports_invalid_route_source_address_as_controlled_error` epäonnistuivat
alkuperäisellä toteutuksella ja läpäisevät korjauksen jälkeen.

## Korjattu: Pingin stdout peitti teknisen suoritusvirheen

Yhteinen Command Runner hyväksyy pingille vain paluuarvot 0 ja 1. Koodi 2 ja
muut odottamattomat koodit käsitellään virheinä myös stdoutin sisältäessä tekstiä.
Pingin tulosrajapinta välittää olennaisen virheviestin `PingResult.error`-kentässä
käyttöliittymälle.

`test_run_ping_reports_error_returncode_even_with_stdout` epäonnistui alkuperäisellä
ping-toteutuksella: se palautti stdout-otsakkeen odotetun virheilmoituksen sijaan.
Sama testi läpäisi integraation jälkeen koodeilla 2, 3 ja -15. Myös
`test_run_ping_diagnostic_returns_technical_failure_instead_of_stdout_statistics` varmistaa,
että tekninen virhe säilyy tulosoliossa eikä stdoutin onnistuneita tilastoja käytetä.
CLI-esityksen varmistaa `test_main_reports_ping_technical_failure_instead_of_stdout_statistics`.
Paluuarvon 1 tavanomainen pakettihävikki on edelleen hyväksytty diagnostiikkatulos.

## Korjattu: Täydellinen pakettihävikki luokiteltiin tekniseksi epäonnistumiseksi

`test_total_packet_loss_is_a_completed_measurement` kirjoitettiin ennen muutosta.
Se epäonnistui alkuperäisellä toteutuksella, joka palautti tilan `failed` ja
virheen `No latency data available`. Rakenteinen tulos palauttaa nyt tilan
`COMPLETED`, `reachable=False`, 100 prosentin hävikin ja puuttuvat RTT-arvot
arvoina `None`. ICMP-vastausten puuttuminen ei todista internetyhteyden katkeamista.
Aikakatkaisu pysyy erillisenä `TIMEOUT`-tilana myös silloin, kun osittainen stdout
sisältää jäsennettäviä tilastoja.

## Nykyisen vaiheen rajaukset ja jäljellä oleva tekninen velka

`PING_ERROR:`-merkkijonoihin perustuva teknisten virheiden välittäminen ja tulkinta
on poistettu. Pingin apufunktiot nostavat poikkeuksia, ja `ping_target()` muuntaa
ne kerran rakenteiseksi tulokseksi. DNS:n ja verkkodiagnostiikan tekniset
komentovirheet nostetaan edelleen poikkeuksina nykyisen sopimuksen mukaisesti.

CLI-riippuvuus on poistettu: `run_ping_diagnostic()` korvaa `handle_ping()`-funktion
ja palauttaa mittaukset sekä analyysit `PingResult`-oliossa. Main välittää olion
Output-moduulille, joka esittää valmiit tiedot muuttamatta niitä. Pakettihävikin
luokittelu kuuluu nyt Analysis-moduuliin, ja selitystekstit jäävät käyttöliittymään.
Tietomallien tyyppivihjeet eivät validoi mittausarvoja ajon aikana. Vaiheesta 9 lähtien
komentotulosteet validoidaan alueiden `parser.py`-moduuleissa ennen tietomallien muodostamista.
Itse muodostetut mallit (esim. GUI:sta) eivät kulje parserien kautta.

Vaiheen 11 rajaukset (Service Layer):

- `get_listening_ports()` on edelleen kaikki tai ei mitään. Yksikin tunnistamaton `ss`-rivi
  estää koko socket-listan, koska vaiheen 10 parserisopimusta ei muutettu.
- Ratkaistu vaiheessa 14C.2: `lookup_ip_addresses()` käyttää `dns.lookup_addresses()`-funktiota,
  joka hakee IPv4:n ja IPv6:n toisistaan riippumatta. Vanha `dns.ipv_check()` on säilytetty
  ennallaan (kaikki tai ei mitään) olemassa olevia kutsujia varten.
- Ratkaistu vaiheessa 14C.2: `RoutingSnapshot.error_codes` tallentaa kentän rakenteisen
  virhekoodin tekstin rinnalle.
- Python-versiot (vaihe 13.1): vähimmäisversio 3.11 (`requires-python = ">=3.11"`),
  ensisijainen kehitysversio ja Docker-ympäristö 3.12. Paikallisesti testit on ajettu vain
  Python 3.12:lla. Vaiheen 13.2 CI-putki ajaa testit versioilla 3.11–3.14; yhteensopivuus on
  todennettu vasta, kun nämä GitHub Actions -ajot ovat onnistuneet. Docker-ympäristön
  versiotestaus on edelleen erillinen tehtävä.

Vaiheen 13.2 rajaukset (CI):

- CI ajaa testit Ubuntu 24.04:llä ilman verkkodiagnostiikkaa oikeaan verkkoon.
  Kaksi Command Runnerin testiä käyttää oikean järjestelmän komentoresoluutiota.
  Vaiheesta 16.10.6 alkaen niiden ohitus, puuttuminen tai epäonnistuminen estää
  laatuportin läpäisyn. Muiden jakeluiden ja Docker-imagen hyväksyntä on erillinen.
- pip-audit tunnistaa vain julkisissa haavoittuvuustietokannoissa (PyPI/OSV) olevat
  haavoittuvuudet. Linux-järjestelmätyökaluja (`ping`, `ip`, `dig` ym.) ei auditoida.
- Vaiheessa 16.10.6 pip, setuptools sekä kehitys- ja auditointityökalujen
  riippuvuudet lukittiin requirements-tiedostoissa versioihin ja SHA-256-tiivisteisiin.
  CI tarkistaa auditointiraportin kattavuuden asennettujen versioiden luetteloa vasten.
  Versiopäivityksen yhteydessä myös hyväksyttyjen wheelien tiivisteet päivitetään.
- Branch protection ja vaadittu status check (`CI Quality Gate`) on otettava käyttöön
  GitHubin asetuksista käsin ensimmäisen onnistuneen ajon jälkeen.

Vaiheen 12 rajaukset (paketointi):

- Dockerfile asentaa sovelluksen editable-asennuksena hash-lukittuun ympäristöön.
  CI testaa wheelin erillisestä asennuksesta repositorion ulkopuolella.
- Vaiheesta 16.10.6 alkaen CI ja Docker käyttävät ennalta asennettua lukittua
  setuptools-versiota ja suorittavat paikallisen koonnin asetuksilla
  `--no-index --no-build-isolation`. Oletusasetuksilla tehtävä eristetty PEP 517
  -koonti voi hakea pyproject.tomlissa kiinnitetyn backendin pakettilähteestä.

Vaiheen 10 rajaukset:

- Multipath-oletusreitti raportoidaan virheenä (vaihe 13); yksittäistä seuraavaa hyppyä ei
  valita. Laajempi multipath-tuki on suunniteltu vaiheeseen 37 (Advanced Diagnostic
  Collection). Policy routingia (`ip rule`) ei arvioida, koska `ip -4 route` näyttää vain
  main-taulun; suunniteltu vaiheeseen 37. `linkdown`-reitit ovat ehdokkaita, kuten ytimen oletusasetuksella
  (`ignore_routes_with_linkdown=0`); jos asetus on käytössä, valinta voi poiketa ytimestä.
  Täsmällinen ratkaisu olisi `ip -4 route get <kohde>` (uusi ominaisuus).
- Palvelunimi on edelleen porttiin perustuva ehdotus. Kuuntelevan osoitteen altistusta
  (loopback vai kaikki liitännät) ei luokitella (vaatisi uuden tietomallikentän).
  Luokittelu on suunniteltu vaiheeseen 16 (Rule-based Root Cause Analysis). Wildcard-osoitteeseen
  (`0.0.0.0`, `::`, `*`) sidottu socket ei yksin todista ulkoista saavutettavuutta tai
  tietoturvahaavoittuvuutta: palomuuri, reititys ja palvelun oma pääsynhallinta ratkaisevat sen.
- Kun yhtään vastausta ei ole saatu, ping odottaa viimeisen paketin jälkeen enintään
  `PING_REPLY_WAIT` (2 s). Tätä hitaammat vastaukset lasketaan hävityiksi.

Vaiheen 9 rajaukset:

- Hävikin toleranssi on alle yksi prosenttiyksikkö. Hyvin suurilla pakettimäärillä
  yhden paketin ero voi jäädä toleranssin sisään.
- `mdev`-arvon suhdetta min/max-arvoihin ei tarkisteta.
- Ping-yhteenveto vaatii neljä RTT-arvoa, joten BusyBoxin kolmen arvon muoto
  (`min/avg/max`) tulkitaan virheeksi kuten ennenkin.
- getent `ahosts`-tulosteen virheelliset rivit ohitetaan.
- Jos jäsennys epäonnistuu, tuloksessa ei ole osittaisia mittausarvoja.

Vaiheen 13 rajaukset:

- `getent hosts` palauttaa koodin 2 sekä olemattomalle nimelle että tavoittamattomalle
  resolverille. `DnsQueryResult.resolved=False` tarkoittaa "ei selvitetty", ei NXDOMAINia.
  Sama koskee `ipv_check()`-tulosten tyhjiä osoitelistoja. getent-haun epäonnistuminen ei
  yksin todista DNS-palvelimen toimintahäiriötä (syy voi olla myös olematon nimi,
  `/etc/nsswitch.conf`, paikallinen resolveri tai verkkoyhteys). Tulkinnan tarkentaminen on
  suunniteltu vaiheeseen 16.
- DNS-viivetulos ei kerro vastanneen palvelimen osoitetta (dig `;; SERVER:`); kentän
  lisääminen on julkisen tietomallin muutos.
- `output.clear_screen()` käyttää `os.system("clear")`. Komento on vakio eikä sisällä
  syötettä; muutosta ei tehty.
- Command Runnerin tulosteen kokorajoitus on toteutettu vaiheessa 14C.0 (ks. "Vaiheen 14C.0
  rajaukset").
- Vaiheessa 17 `lookup_ip_addresses()` sai neljän kohteen rajan ja yhteisen,
  oletuksena 80 sekunnin aikabudjetin. `DiagnosticJob` voi peruuttaa keräyksen
  operaatioiden välissä. Käynnissä olevan operaation ja käynnistyneen analyysin
  valmistumista tai aikakatkaisun siivousta odotetaan.
- `cli/main.py`:n neljä kattamatonta haaraa (90->72, 112->95, 115->35, 138->116) ovat
  saavuttamattomia: `read_menu_choice(n)` palauttaa vain arvot 1..n, ja jokainen käsitellään.
- Todellisen Linux-ympäristön hyväksyntätestaus puuttuu edelleen.

Vaiheen 14 rajaukset (Diagnostic Snapshot ja sarjoitus):

- Keräys on peräkkäinen eikä atominen: osiot kuvaavat eri ajanhetkiä. Vaiheesta 17
  alkaen keräyksen voi peruuttaa operaatioiden välissä. Valinnainen kokonaisaikabudjetti
  toteutettiin vaiheessa 14C.3. Oletuspyynnön kumulatiivinen
  aikakatkaisubudjetti on arviolta noin 200 s (reititys 30 s, nmcli ja ss 10 s kumpikin,
  pingit 50 s, josta gateway 20 s, getent ja dig 10 s kumpikin, osoitehaut 4 × 2 × 10 s). Arvio
  ei ole taattu kokonaiskeston yläraja.
- Ratkaistu vaiheessa 14C.2: ping-, DNS- ja reititystulokset kuljettavat alkuperäisen
  poikkeusluokan rakenteisen koodin (`error_code`), joten puuttuva `ping` näkyy tilana
  UNAVAILABLE / `command_not_found`. Virhetekstistä ei edelleenkään päätellä tilaa.
- Ratkaistu vaiheessa 14C.2: PARTIAL on tuettu reititykselle ja osoitehaulle (osoiteperhe
  kenttänä `ipv4`/`ipv6`).
- `RoutingSnapshot.routes` sisältää raakoja `ip route` -rivejä. Niitä ei viedä sarjoitettuun
  snapshotiin (D1), joten vienti ei sisällä kaikkea muistissa olevan mallin tietoa.
  Nykyinen analyysi jäsentää rajatun osan talletetun IPv4-päätaulun oletusreiteistä.
  IPv6-reitit, policy routing, muut taulut ja multipath-tulkinta jäävät rajauksen ulkopuolelle.
- Sarjoitus ei anonymisoi: IP-osoitteet, hostnamet, liitäntä- ja yhteysnimet (SSID), gateway
  ja socketit ovat arkaluonteisia (D2). C0/C1-ohjausmerkit hylätään, mutta JSON-escapointi ei
  tee datasta turvallista HTML-, GUI-, loki- tai päätetulostukseen. Unicoden bidi-ohjausmerkkejä
  (U+202A–U+202E, U+2066–U+2069), nollaleveitä merkkejä (U+200B–U+200F, U+FEFF) ja
  rivierottimia U+2028/U+2029 ei hylätä, koska yksi vihamielinen SSID muuttaisi muuten koko
  osion virheelliseksi. Rivierottimet voivat aiheuttaa rivinvaihtoinjektion lokeissa tai
  päätteessä, jos JSON tuotetaan asetuksella `ensure_ascii=False`. Vaiheen 17
  `diagnostic_display_text()` tekee ohjausmerkit näkyviksi. GUI:n on käytettävä
  tulokselle tekstimuotoista esitystilaa (D3).
- Snapshot on muuttuva ja kutsujan omistama. Analyysi ja vienti käyttävät
  rajattua, validoitua kopiota. Kutsuja synkronoi kirjoitukset, jos kopion on
  kuvattava täsmälleen yhtä syötteen tilaa. Snapshot ei todista havaintojen alkuperää.
- Gateway-ping lukee reititystaulun uudelleen, joten se voi kuvata eri hetken kuin
  reititysosio.
- Command Runnerin ympäristön, `PATH`-haun ja tulosteen rajaus on ratkaistu vaiheessa 14C.0
  (ks. "Vaiheen 14C.0 rajaukset"). Snapshot-keräys tukee vaiheen 14C.3
  valinnaista yhteistä aikabudjettia. Sen ylitysrajat on kuvattu jäljempänä.

Vaiheen 14C.0 rajaukset (Command Runner Security Hardening):

- Resoluutio tarkistaa tiedoston ja hakemistoketjun (`stat`) ennen suoritusta, mutta
  tarkistuksen ja `exec`-kutsun välillä on millisekunnin mittainen TOCTOU-ikkuna. Vaihto
  ikkunassa vaatii root-oikeudet. Lisäksi tiedostojärjestelmän ACL:t, mount-asetukset ja
  file capabilities eivät näy `stat`-tilassa. Jäännösriski on hyväksytty; `fexecve` ei sovi
  argv[0]-/multi-call-käyttöön.
- Vain uid 0 omistamat tiedostot ja hakemistot hyväksytään (`TRUSTED_OWNER_UIDS = (0,)`).
  User namespace -ympäristössä, rootless-kontissa ja tässä kehityssandboxissa järjestelmän
  tiedostot näkyvät omistajana `nobody` (uid 65534), jolloin jokainen komento hylätään
  (`CommandUntrustedError`, snapshotissa UNAVAILABLE / `command_unavailable`). Aidot
  komentoajot eivät siksi onnistu näissä ympäristöissä; testit ovat mockattuja, ja
  oikean järjestelmän resoluutiotestit ohitetaan, kun `/usr/bin` ei ole uid 0 -omisteinen.
- Luotetut hakemistot ovat `/usr/bin`, `/usr/sbin`, `/bin` ja `/sbin`. `/usr/local/*`, `/opt`
  ja `$HOME` on jätetty pois, joten ylläpitäjän asentamaa `ping`- tai `ip`-komentoa ei
  löydy. Jakelukohtainen polkuvalinta kuuluu alustakerrokseen (14C.2).
- Aikakatkaisun pahin kokonaisaika on `timeout` + 1 s (`TERMINATE_GRACE_SECONDS`) ja
  `select`-aikaviipaleen enintään noin 0,2 s viive. Kuolemattoman (D-tilan) prosessin reapaus
  siirretään taustasäikeelle 5 s jälkeen. Kumulatiivinen aikabudjetti kasvaa
  aikakatkaisujen määrän verran sekunnilla (vaiheen 14 arvio ei ole taattu yläraja).
- Aikakatkaisu, rajan ylitys ja keskeytys lopettavat komennon prosessiryhmän. Jälkeläinen,
  joka kutsuu `setsid`-funktiota tai vaihtaa ryhmää, pakenee ryhmän lopetuksesta. Lisäksi
  `killpg` voi teoriassa osua uudelleenkäytettyyn pid-arvoon, jos ryhmä on tyhjä ja pid
  ehditään antaa uudelleen millisekunneissa. Normaalissa onnistumisessa (pääprosessi päättynyt
  ja molemmat putket suljettu) ryhmälle ei lähetetä signaalia, joten jälkeläinen, joka on
  sulkenut putkensa ja jatkaa ryhmässä, jää eloon. Nykyiset komennot eivät tee näin.
- Rajan ylitys (stdout-, stderr- tai yhteisraja) on tekninen virhe (`CommandOutputLimitError`),
  ei mittaustulos. Poikkeuksen `stdout`/`stderr` voivat sisältää arkaluonteista dataa
  (rajattuna), eikä niitä saa lokittaa tai sarjoittaa.
- Vaihe 14C.1 poisti CLI:n shellin kautta tehdyn ruudun tyhjennyksen. Tyhjennys käyttää
  kiinteää ANSI-sekvenssiä vain tuetussa interaktiivisessa päätteessä.
- Ratkaistu vaiheessa 14C.2 (alla oleva kuvaus koskee vaihetta 14C.0): uusille poikkeuksille ei ollut omia snapshot-`IssueCode`-arvoja. `CommandPermissionError`,
  `CommandStartError` ja `CommandOutputLimitError` näkyvät koodina `command_failed` ja
  `CommandUntrustedError` koodina `command_unavailable`, joten syy (käyttöoikeus, käynnistysvirhe,
  liian suuri tuloste, epäluotettava polku) katoaa. Ehdotus vaiheisiin 14C.1/14D (additiivinen
  muutos): `command_permission_denied`, `command_untrusted`, `command_output_too_large`,
  `command_start_failed` ja tarvittaessa `CollectionStatus`-täsmennys.
- Komentokohtainen argumenttikielioppi on suljettu: uusi komento, lippu tai alikomento vaatii
  `COMMAND_POLICIES`-muutoksen, testin ja Tech Leadin hyväksynnän. `dig` hyväksyy hostin vain
  `-q`-lipun arvona.
- `dig -r` (ei `~/.digrc`) on pakollinen Runnerin kokonaisessa dig-komentomuodossa.
  Tuki on tarkistettu paikallisesti (`dig -h`), BIND 9.16–9.20
  päätelty versionumerosta, ei ajettu.
- Testaamatta: dig `.digrc`-lukeminen (T12) vaatii verkon eikä kuulu verkottomaan
  testiajoon; D-tilan prosessin reaper-säie testataan vain mock-tasolla. Popenin `FileNotFoundError`
  tulkitaan aina puuttuvaksi komennoksi (`CommandNotFoundError`), koska `cwd` on aina `/`.

Vaiheen 14C.1 havainnot:

- Jos komentoprosessi päättyy mutta putken EOF ei saavu lukuajan kuluessa, Runner
  lopettaa ryhmän ja nostaa `CommandIncompleteOutputError`-poikkeuksen. Rajattu
  osatulos säilyy teknisessä kontekstissa. Nykyiset prosessiryhmän ja PID:n
  uudelleenkäytön rajoitukset koskevat yhä tätä siivouspolkua.
- `get_system_info()` kuvaa käynnissä olevaa Linux-ympäristöä. Varalähde ja
  tavanomainen os-release-linkki tuetaan. Poikkeavat linkkijärjestelyt ovat
  `unsafe_file`-havaintoja. Kontin isäntäjakelua, konttia ja hypervisoria ei päätellä.
- Snapshotin järjestelmätieto on opt-in ja vain Python-mallissa. v1 JSON ei
  sisällä uutta kenttää. Hostname on mahdollisesti tunnistava tieto.
- Snapshotin muiden osien virhesyy ja IPv4/IPv6-osatulokset on toteutettu vaiheessa
  14C.2; kokonaisaikabudjetti on toteutettu vaiheessa 14C.3.
- Aito järjestelmätietojen vertailu tehtiin Linux Mint 22.3:ssa. Ubuntu, Debian,
  Fedora ja Rocky Linux tarkistettiin tässä vaiheessa vain testifixtureilla.
  Docker-toimivuustestiä ei ajettu.

Vaiheen 14C.2 rajaukset (Structured Diagnostic Errors & Partial Results):

- Schema 1 -vienti (oletus) ei pysty esittämään osoiteperheiden osatuloksia. Osittain tai
  kokonaan epäonnistunut osoitehaku viedään koko haun virheenä (`value: null`) ensimmäisen
  epäonnistuneen perheen tilalla ja koodilla, joten valmistuneen perheen osoitteet puuttuvat
  v1-viennistä. Valinnainen schema 2 (`snapshot_to_dict(snapshot, schema_version=2)`) esittää ne.
- Schema 1:n arvot muuttuvat tarkemmiksi olemassa olevan koodijoukon sisällä: puuttuva
  `ping`/`ip`-komento on nyt `UNAVAILABLE`/`command_unavailable` (aiemmin `FAILED`/
  `measurement_failed`), gateway-ping ilman oletusreittiä `UNAVAILABLE`/`dependency_unavailable`
  ja digin paluukoodi 9 aina `FAILED`/`measurement_failed` (aiemmin tekstin perusteella
  joskus `TIMEOUT`/`command_timeout`, vaikka komento ei aikakatkaistu). Avaimet, tilat ja
  koodijoukko eivät muuttuneet.
- Uusi tiukka perheparseri hylkää getent-tulosteen, jossa on virheellinen rivi (aiemmin rivi
  ohitettiin). Vanha `parse_getent_addresses()` ja `ipv_check()` säilyttävät lempeän käytöksen.
- `DnsLatencyResult.execution_status` voi digin paluukoodilla 9 olla yhä TIMEOUT
  (CLI-yhteensopivuus), mutta `error_code="dns_no_response"` ja snapshot-tila FAILED kertovat,
  ettei kyse ole Command Runnerin aikakatkaisusta.
- `unsupported_operation` syntyy vain `run_ping_diagnostic()`-kutsun tuntemattomasta kohteesta;
  snapshot validoi kohteet etukäteen, joten koodi ei esiinny snapshotissa.
- Virhekoodi ei ole juurisyy: tyhjä osoitelista, `dns_no_response` tai 100 % pakettihävikki
  ei kerro, mikä resolveri, linkki tai nimi on vikaantunut.
- `DiagnosticSnapshot.schema_version` on edelleen 1 (muistimallin versio); vientiskeema
  valitaan vientihetkellä. Viennille ei ole deserialisointia.

Vaiheen 14C.3 rajaukset (Snapshot Time Budget & Partial Completion):

- Kokonaisaikabudjetti (`collect_diagnostic_snapshot(time_budget=...)`) on valinnainen;
  oletus `None` säilyttää aiemman toiminnan ilman kokonaisaikarajaa. Enimmäisarvo 600 s.
- Budjetti voi ylittyä: executable-resoluutio, prosessin käynnistys ja pysäytetyn komennon
  turvallinen siivous (SIGTERM, enintään 1 s, SIGKILL, noin 0,2 s pollaus, kuolemattomalla
  prosessilla lisäksi enintään 5 s) eivät lyhene budjetin mukana. Reaaliaikaista takuuta ei ole.
- Jo aloitettua synkronista tiedostolukua (järjestelmätieto) ei keskeytetä; budjetti
  tarkistetaan vain ennen sitä.
- Kun komennon oma aikaraja ja jäljellä oleva budjetti ovat yhtä suuret, aikakatkaisu
  raportoidaan komennon omana (`command_timeout`). Hyvin pieni ero voi siksi näkyä
  kumpana tahansa; seuraava osio merkitään joka tapauksessa `time_budget_exhausted`.
- Schema 1 ei pysty esittämään "pyydetty mutta aloittamatta" -tilaa. Se viedään tilana
  UNAVAILABLE / `dependency_unavailable` (ei onnistuneena eikä `not_requested`). Aikakatkaistu
  tulos, jossa on myös aloittamatta jäänyt osa, viedään v1:ssä tilana FAILED /
  `measurement_failed`.
- `NOT_COLLECTED` tarkoittaa nyt "ei yritetty": syy on koodissa (`not_requested` tai
  `time_budget_exhausted`). Kuluttajan, joka tulkitsi tilan aina "ei pyydetty", on
  tarkistettava koodi.
- Gateway-ping lukee reititystaulun uudelleen; jos budjetti loppuu sen jälkeen, ping on
  `SKIPPED` ja snapshotissa `NOT_COLLECTED` ilman ajoitusta, vaikka reitin luku ehti tapahtua.
- DNS-viivetesti ajaa `dig`-komennon kerran; toistosarjoja ja niiden osatuloksia ei ole.
- Todellista komentojen ajoa ei voitu mitata kehityssandboxissa (`command_untrusted`).

Vaiheen 14C.4 rajaukset (Local IP Configuration):

- Kerääjä on valinnainen (`include_local_addresses=False`), jotta oletuspyyntö ja sen
  komentojoukko eivät muutu. Version 1.0 käyttöliittymän on pyydettävä se erikseen.
- Ainoa tietolähde on `ip -j address show` (iproute2:n JSON-tuki). Hyvin vanha iproute2
  ilman JSON-tukea antaa parserivirheen (FAILED/`parsing_failed`); tekstiparseria ei toteutettu.
- Liitäntänimen on läpäistävä nykyinen konservatiivinen `validate_interface_name`. Tätä
  tiukemmat tai erikoismerkkejä sisältävät nimet hylätään ja lasketaan
  (`rejected_interface_count`); niiden osoitteet puuttuvat tuloksesta.
- `flags` sisältää vain sallitut osoite-flagit. `dynamic` ei todista DHCP:tä.
- Osoitteiden elinajat, label-aliakset, peer-osoitteet (point-to-point) ja link-tason
  tiedot (MAC, broadcast, MTU, operstate) jätetään pois.
- Reititysosion osoite (`get_ip()`) ja tämä osio kerätään eri hetkinä, eikä niitä yhdistetä.
- Schema 1 ei sisällä osiota; vain schema 2 vie sen.
- Todellinen vertailu tehtiin vain sandboxin loopback-liitännällä ja suoraan
  `ip`-komennolla; Runnerin kautta komento hylättiin (`command_untrusted`).

Vaiheen 14C.5 rajaukset (DNS Configuration):

- Kerääjä on valinnainen (`include_dns_configuration=False`), jotta oletuspyyntö ei muutu.
- Vain `/etc/resolv.conf` ja yksi symbolinen linkki tunnettuun resolver-tiedostoon
  hyväksytään. Muut järjestelyt (esim. linkki omaan polkuun tai linkkiketju) ovat
  `file_unsafe`. Rikkinäinen linkki raportoidaan `file_missing`.
- Linkin kohde tarkistetaan `readlink`- ja `abspath`-funktioilla. Polun välihakemistojen
  linkkejä (esim. `/var/run` tai merged-usr `/lib`) ei ratkaista; tiedosto avataan
  `O_NOFOLLOW`-lipulla vain viimeisen osan osalta. `lstat`- ja `open`-kutsujen välinen
  TOCTOU-ikkuna on sama kuin os-release-luvussa (vaatii root-oikeudet).
- Tiedoston vaihtumista lukemisen aikana ei havaita; luku on yksi rajattu luku samasta
  deskriptorista.
- Rivin lopun kommentteja ei tulkita erikseen, kuten ei glibc:kään: `nameserver`-rivillä
  käytetään vain ensimmäistä arvoa, ja `search`-rivin `#` hylätään (lasketaan), mutta sen
  jälkeiset kelvolliset sanat hyväksytään domaineiksi glibc:n tapaan.
- Tokenointi noudattaa glibc:tä: rivit vain `\n`-merkistä, avainsana ensimmäisestä
  sarakkeesta, arvot välilyönnillä tai tabulaattorilla. Yksikin virheellinen UTF-8-tavu
  tekee koko tiedostosta `file_invalid_encoding`.
- "Tehokas" hakulista ei huomioi ympäristömuuttujia `LOCALDOMAIN` ja `RES_OPTIONS` eikä
  glibc:n paluuta hostnamen domainiin. `search .` ja puuttuva search-rivi näyttävät samalta.
- `resolvectl dns` ajetaan vain systemd-resolvedin tiedostoille ja vain, kun
  `systemd-resolved`-prosessi näkyy jo `/proc`-hakemistossa (D-Bus-aktivointi voisi
  muuten käynnistää pysäytetyn palvelun). Kontissa tai eri PID-nimiavaruudessa prosessia
  ei nähdä, jolloin tulos on `dependency_unavailable`. Tarkistuksen ja komennon välillä
  on lyhyt ikkuna, jossa palvelu voi pysähtyä. Aktivointikäytöstä ei voitu todentaa
  sandboxissa (ei D-Busia). Jos resolv.conf on staattinen mutta systemd-resolved on
  käytössä, sen palvelimia ei kerätä.
- `resolvectl`-tulosteen yksikin tunnistamaton rivi tai virheellinen liitäntänimi hylkää
  koko palvelinlistan (ParsingError → PARTIAL), toisin kuin 14C.4:n laskeva malli.
- Tiedostokoodeja (`file_*`) ei ole sidottu malliin vain DNS-osioon.
- Aloitettua resolv.conf-lukua (esim. NFS-`/etc`) ei keskeytetä aikabudjetin vuoksi.
- Malli ei sisällä suunnitelman kenttää `nameserver_limit_exceeded` eikä yhteistä
  `rejected_entry_count`-kenttää: raja on johdettavissa (`len(nameservers) > 3`), ja
  hylätyt rivit lasketaan erikseen kenttiin `rejected_nameserver_count` ja
  `rejected_search_count`, jotta PARTIAL-syy kohdistuu oikeaan kenttään.
- `resolvectl`-palvelimista tuetaan vain pelkkä IP ja IPv6:n `%scope`. Portti ja
  `#palvelinnimi` lasketaan tukemattomiksi (PARTIAL).
- Resolverin ohjelmistoa ei tunnisteta, eikä split-DNS-reititystä mallinneta.
- Kehitysympäristössä `resolvectl` hylättiin (`command_untrusted`), eikä D-Bus-yhteyttä ollut.
  Todellista `resolvectl dns` -tulostetta ei siksi verrattu.

Vaiheen 14C.6 rajaukset (Interface Statistics):

- Kerääjä on valinnainen (`include_interface_statistics=False`), jotta oletuspyyntö ei muutu.
- Laskurit ovat kumulatiivisia. Delta-analyysia, nopeuksia tai tulkintaa ei tehdä.
- v2 vie laskurit desimaalimerkkijonoina, koska 64-bittiset arvot voivat ylittää
  JSON-viennin turvarajan 2^53−1. Muut kokonaisluvut (MTU, indeksi, laskurimäärät) pysyvät
  JSON-lukuina.
- 32-bittinen `stats`-varalähde voi kiertää ympäri; sitä käytetään vain, kun `stats64` puuttuu.
- MTU:n on oltava positiivinen; liitäntä, jonka MTU on 0, merkitään virheelliseksi kentäksi
  (PARTIAL).
- Liitäntänimi validoidaan nykyisellä konservatiivisella säännöllä; hylätyt liitännät
  lasketaan, ja niiden tiedot puuttuvat.
- Tilastot, IP-osoitteet ja NetworkManagerin tilat kerätään eri komennoilla eri hetkinä.
- Kahdesta saman indeksin merkinnästä ensimmäinen säilytetään ja jälkimmäinen lasketaan
  hylätyksi (sama kuin 14C.4); tulos on PARTIAL.
- `stats`-varalähteen arvoja ei rajata 32 bittiin; raja on 2^64−1 kuten `stats64`:llä.
- Tyhjä liitäntälista on COMPLETED, vaikka Linuxissa on yleensä aina `lo`.
- Tuhansien liitäntöjen isännillä (esim. konttisolmut) tuloste voi ylittää 3 MiB:n rajan,
  jolloin osio on FAILED / `command_output_limit_exceeded`.
- Todellinen vertailu tehtiin vain sandboxin loopback-liitännällä suoraan `ip`-komennolla;
  Runnerin kautta komento hylättiin (`command_untrusted`).

Suunnitellut käsittelyvaiheet:

| Avoin rajoite | Vaihe |
|---|---|
| Policy routing | 37 |
| Multipath-reitityksen laajempi tuki | 37 |
| getent-tulosten tulkinnan epävarmuus | 16 |
| Socket-osoitteiden luokittelu | 16 |
| Käynnissä olevan operaation keskeyttäminen ennen sen omaa aikakatkaisua | Myöhempi kehitys |
| Snapshot-IssueCodet Command Runnerin uusille virheluokille | Ratkaistu 14C.2 |
| Jakelukohtaiset luotetut hakemistot ja `/usr/local` | Siirretty (ei 14C.2:n rajauksessa; vaatisi Command Runnerin turvarajan muutoksen ja erillisen hyväksynnän) |
| Turvallisen tekstiesityksen kytkeminen GUI:n widgetteihin | GUI-integraatio |
| Python 3.11-, 3.13- ja 3.14-yhteensopivuustestaus | CI (vaihe 13.2); Docker-testaus erikseen |

Nykyistä diagnostiikkalogiikkaa ei ole muutettu näiden tulevien tehtävien vuoksi.
