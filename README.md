# nullroom

Szyfrowany czat w terminalu. Jedna osoba uruchamia pokój na swoim komputerze, reszta wchodzi, podając adres, nick i hasło. Działa w sieci lokalnej albo przez internet (Tor), bez wynajmowania serwera.

## Wymagania

- Linux, macOS lub WSL na Windowsie
- Python 3.11 lub nowszy
- `pip install cryptography`
- Tor, jeśli pokój ma działać przez internet (Fedora: `sudo dnf install tor`)

## Użycie

Uruchomienie pokoju:

```
python3 nullroom.py host          # sieć lokalna
python3 nullroom.py host --tor    # internet, adres .onion
```

Enter zamiast hasła losuje mocne hasło. Program wypisze komendę, którą trzeba podać innym.

Wejście do pokoju:

```
python3 nullroom.py join 192.168.1.10
python3 nullroom.py join <adres>.onion
```

Kto wejdzie z komputera i konta, na którym działa pokój, zostaje adminem.

## Komendy

| Komenda | Działanie |
|---|---|
| `/kto` | kto jest w pokoju |
| `/msg nick tekst` | prywatna wiadomość |
| `/plik nick ścieżka` | wysłanie pliku (do 100 MB) |
| `/przyjmij nick`, `/odrzuc nick` | odpowiedź na propozycję pliku |
| `/przerwij` | przerwanie przesyłania |
| `/dzwiek`, `/czysc`, `/pomoc`, `/wyjdz` | dźwięk, ekran, pomoc, koniec |
| `/kick`, `/ban`, `/unban`, `/lock`, `/unlock` | tylko admin |

Odebrane pliki trafiają do `~/nullroom-pliki`.

## Bezpieczeństwo

Połączenia są szyfrowane AES-GCM. Klucz powstaje z hasła (scrypt) i jednorazowych kluczy X25519, więc późniejsze poznanie hasła nie odsłania nagranych wcześniej rozmów.

Ograniczenia:

- Kod nie przeszedł niezależnego audytu. Do poufnych spraw lepiej użyć Signala.
- Komputer, na którym działa pokój, ma dostęp do treści rozmów, prywatnych wiadomości i plików.
- Ban dotyczy nicku, a nie osoby.
- Pliki nie są sprawdzane pod kątem wirusów.

Klucz adresu `.onion` leży w `~/.local/share/nullroom/host`. Nie należy go nikomu udostępniać ani dodawać do repozytorium.

## Licencja

[MIT](LICENSE)
