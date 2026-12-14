# Hakola Vault v0.5.0

Paikallinen, salattu salasanaholvi työpöydälle (`Python` + `CustomTkinter` + `ttk.Treeview`).

## Ominaisuudet

* **Vahva salaus:** `PBKDF2HMAC` (SHA-256, 480 000 iteraatiota, satunnainen 16 tavun suola) ja `Fernet` (AES-128).
* **Turvallinen tallennus:** Oletuksena paikallinen holvitiedosto `hakola_vault.local.dat` ja atominen tallennus väliaikaistiedoston (`.tmp`) kautta.
* **Muutosten seuranta ja sulkemisvaroitus:** Seuraa tallentamattomia muutoksia (`*` otsikossa) ja kysyy tallennuksesta ennen sulkemista tai holvin lukitsemista.
* **Pääsalasanan vaihto:** Mahdollisuus vaihtaa pääsalasana ja salata holvi uudelleen uudella suolalla.
* **Merkintöjen hallinta:** Lisäys, muokkaus (myös kaksoisklikkauksella), poisto, haku, sarakelajittelu, monivalinta (`Ctrl` / `Shift`) sekä tunnuksen ja salasanan pikakopiointi leikepöydälle.
* **Salasanageneraattori:** Satunnaisen 20 merkin salasanan arvonta suoraan merkintädialogissa.
* **CSV-tuonti ja -vienti:** Merkintöjen tuonti CSV-tiedostosta (`Tuo CSV`) sekä vienti CSV-muotoon (`Vie CSV`) selkokielisyysvaroituksen kera.
* **Varmuuskopiointi:** Erillisen `.dat`-varmuuskopion tallennus haluttuun kansioon.
* **Käyttöliittymä ja kuvake:** Tumma teema, suurennettuna käynnistyvä pääikkuna Windowsilla (`zoomed`) ja sovelluskuvake (`vault.ico`).

## Huomioitavaa

* **Älä unohda pääsalasanaa** — sitä ei voi palauttaa.
* **CSV-tiedostot ovat salaamattomia** — käsittele tuotuja ja vietyjä CSV-tiedostoja varoen ja poista ne levyltä, kun et enää tarvitse niitä.
