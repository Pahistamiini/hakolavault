# Hakola Vault v0.5.0

Paikallinen, salattu salasanaholvi työpöydälle (`Python` + `CustomTkinter` + `ttk.Treeview`).

## Ominaisuudet

- **Vahva salaus:** `PBKDF2HMAC` (SHA-256, 480 000 iteraatiota, satunnainen 16 tavun suola) ja `Fernet` (AES-128).
- **Turvallinen tallennus:** Oletuksena paikallinen holvitiedosto `hakola_vault.local.dat` ja atominen tallennus väliaikaistiedoston (`.tmp`) kautta.
- **Pääsalasanan vaihto:** Mahdollisuus vaihtaa pääsalasana ja salata holvi uudelleen uudella suolalla.
- **Merkintöjen hallinta:** Lisäys, muokkaus (myös kaksoisklikkauksella), haku, sarakelajittelu, monivalinta (Ctrl/Shift) joukkopoistoa varten sekä salasanageneraattori.
- **Leikepöytäkopiointi:** Käyttäjätunnuksen ja salasanan nopea kopiointi.
- **CSV-tuonti ja varmuuskopiointi:** Merkintöjen tuonti CSV-tiedostosta aikaleimojen normalisoinnilla sekä manuaalinen varmuuskopiointi `.dat`-tiedostoon.

## Asennus ja käyttö

1. Kloonaa repositorio:
   ```bash
   git clone [https://github.com/Pahistamiini/hakolavault.git](https://github.com/Pahistamiini/hakolavault.git)
   cd hakolavault
