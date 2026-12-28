#!/usr/bin/env python3
"""Szyfrowany czat w terminalu.

    python3 nullroom.py host                 pokój w sieci lokalnej
    python3 nullroom.py host --tor           pokój dostępny przez internet
    python3 nullroom.py join 192.168.1.10    wchodzi do pokoju
    python3 nullroom.py join abc...xyz.onion
"""

import argparse
import asyncio
import atexit
import base64
import contextlib
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import pathlib
import queue
import re
import secrets
import shlex
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey, X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

PORT = 5050
MAGIC = b"CZAT3"
SALT_LEN = 16
PUBLIC_LEN = 32
MAX_FRAME = 16 * 1024
MAX_TEXT = 2000
MAX_FILE = 100 * 1024 * 1024
CHUNK = 10 * 1024
MAX_CHUNK_TEXT = 14000  # kawałek po zakodowaniu w base64
WINDOW = 32  # tyle kawałków może być w drodze bez potwierdzenia
DOWNLOADS = pathlib.Path.home() / "nullroom-pliki"
MAX_CONNECTIONS = 32
MAX_BACKLOG = 1024 * 1024  # tyle danych może czekać na zbyt wolnego klienta
LOGIN_TIMEOUT = 10
TOR_LOGIN_TIMEOUT = 60
TOR_START_TIMEOUT = 180
TOR_CONNECT_TIME = 120  # świeży adres .onion bywa widoczny dopiero po chwili
BAD_PASSWORD_DELAY = 1
MIN_PASSWORD = 12
COMMON = ("haslo", "password", "qwerty", "admin", "nullroom", "tajne", "polska",
          "abcdef", "123456", "12345", "1234", "123")
NICK_RE = re.compile(r"[\w-]{1,16}")
ONION_RE = re.compile(r"[a-z2-7]{56}\.onion")

GREEN, BRIGHT, DIM, RED, MAGENTA, RESET = (
    "\033[32m", "\033[1;92m", "\033[2;32m", "\033[31m", "\033[95m", "\033[0m",
)
NICK_COLORS = (39, 45, 51, 87, 99, 111, 117, 141, 147, 177, 183, 203, 209, 213,
               215, 219, 221, 227)


class ProtocolError(Exception):
    """Druga strona przysłała coś, czego nie da się przyjąć."""


# --- szyfrowanie i ramki ---------------------------------------------------

def room_key(password, salt):
    password = unicodedata.normalize("NFC", password).encode()
    return Scrypt(salt=salt, length=32, n=2**15, r=8, p=1).derive(password)


def password_problem(password):
    """Zwraca powód odrzucenia hasła albo None. Wyłapuje tylko oczywiste błędy."""
    if len(password) < MIN_PASSWORD:
        return f"hasło musi mieć co najmniej {MIN_PASSWORD} znaków"
    if password.isdigit():
        return "same cyfry są zbyt łatwe do odgadnięcia"
    if len(set(password.casefold())) < 6:
        return "za mało różnych znaków"
    rest = password.casefold().replace("ł", "l")
    for word in COMMON:
        rest = rest.replace(word, "")
    if len(rest) < MIN_PASSWORD - 2:
        return "hasło opiera się na popularnym słowie lub ciągu znaków"
    return None


def random_password():
    """Losowe sylaby, ok. 75 bitów: łatwo podyktować, nie da się odgadnąć."""
    def group():
        return "".join(secrets.choice("bcdfghklmnprstwz") + secrets.choice("aeiou")
                       for _ in range(3))
    return "-".join(group() for _ in range(4))


def shared_secret(private, peer_public):
    try:
        return private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as error:
        raise ProtocolError("nieprawidłowy klucz") from error


class Box:
    """Szyfruje albo odszyfrowuje jeden kierunek jednego połączenia.

    Klucz zależy od hasła i od jednorazowych kluczy X25519, które istnieją
    tylko w pamięci. Kto nagra ruch i później pozna hasło, nic nie odczyta.
    Licznik jest nonce'em, więc powtórzona, pominięta lub zmieniona ramka
    nie przejdzie weryfikacji.
    """

    def __init__(self, key, shared, server_public, client_public, direction):
        session = HKDF(
            algorithm=SHA256(), length=32,
            salt=server_public + client_public, info=MAGIC + direction,
        ).derive(key + shared)
        self._aes = AESGCM(session)
        self._counter = 0

    def _nonce(self):
        nonce = self._counter.to_bytes(12, "big")
        self._counter += 1
        return nonce

    def seal(self, message):
        data = json.dumps(message, ensure_ascii=False).encode()
        return pack(self._aes.encrypt(self._nonce(), data, None))

    def open(self, data):
        try:
            message = json.loads(self._aes.decrypt(self._nonce(), data, None))
        except (InvalidTag, ValueError, RecursionError) as error:
            raise ProtocolError("nieprawidłowa ramka") from error
        if not isinstance(message, dict):
            raise ProtocolError("nieprawidłowa wiadomość")
        return message


def admin_proof(token, server_public, client_public):
    """Dowodzi znajomości klucza admina bez wysyłania go."""
    return hmac.new(token, server_public + client_public, "sha256").hexdigest()


def pack(data):
    if len(data) > MAX_FRAME:
        raise ProtocolError("za duża ramka")
    return struct.pack(">I", len(data)) + data


def frame_length(header):
    length = struct.unpack(">I", header)[0]
    if length > MAX_FRAME:
        raise ProtocolError("za duża ramka")
    return length


def clean(text):
    """Usuwa znaki sterujące, żeby nikt nie wstrzyknął kodów terminala."""
    return "".join(
        c for c in str(text) if unicodedata.category(c)[0] != "C"
    )[:MAX_TEXT]


def data_directory():
    base = os.environ.get("XDG_DATA_HOME") or pathlib.Path.home() / ".local/share"
    directory = pathlib.Path(base) / "nullroom"
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    directory.chmod(0o700)
    return directory


def enable_keepalive(sock):
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for name, value in (("TCP_KEEPIDLE", 30), ("TCP_KEEPINTVL", 10),
                        ("TCP_KEEPCNT", 3)):
        if hasattr(socket, name):
            sock.setsockopt(socket.IPPROTO_TCP, getattr(socket, name), value)


# --- Tor -------------------------------------------------------------------

class TorError(Exception):
    """Nie udało się uruchomić Tora."""


def tor_directory(name):
    """Prywatny katalog Tora. Zwraca None, gdy używa go inny proces."""
    directory = data_directory() / name
    directory.mkdir(mode=0o700, exist_ok=True)
    directory.chmod(0o700)
    lock = open(directory / "nullroom.lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lock.close()
        return None
    atexit.register(lock.close)  # trzyma blokadę do końca programu
    return directory


def start_tor(directory, options):
    """Uruchamia własny proces Tora i czeka, aż połączy się z siecią."""
    config = directory / "torrc"
    config.write_text("\n".join([
        f'DataDirectory "{directory / "data"}"',
        "Log notice stdout",
        f"__OwningControllerProcess {os.getpid()}",  # Tor kończy razem z nami
        *options,
    ]) + "\n")
    try:
        process = subprocess.Popen(
            ["tor", "--defaults-torrc", os.devnull, "-f", str(config)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace",
            start_new_session=True,
        )
    except FileNotFoundError:
        raise TorError("brak programu tor (Fedora: sudo dnf install tor)")
    atexit.register(process.terminate)

    lines = queue.SimpleQueue()

    def read_log():
        ready = False
        for line in process.stdout:  # czytamy do końca, żeby Tor się nie zablokował
            if not ready:
                lines.put(line)
                ready = "Bootstrapped 100%" in line
        lines.put(None)

    threading.Thread(target=read_log, daemon=True).start()
    deadline = time.monotonic() + TOR_START_TIMEOUT
    problem = ""
    while True:
        try:
            line = lines.get(timeout=max(0, deadline - time.monotonic()))
        except queue.Empty:
            process.terminate()
            raise TorError("Tor nie połączył się z siecią na czas") from None
        if line is None:
            raise TorError(f"Tor zakończył pracę: {problem or 'brak szczegółów'}")
        if "[warn]" in line or ("[err]" in line and not problem):
            problem = clean(line).strip()
        if match := re.search(r"Bootstrapped (\d+)%", line):
            print(f"\r{GREEN}[*] Tor: {match[1]}%{RESET}", end="", flush=True)
            if match[1] == "100":
                print()
                return


def start_onion_service(port):
    """Udostępnia lokalny port w sieci Tor i zwraca adres .onion."""
    directory = tor_directory("host")
    if directory is None:
        raise TorError("inny pokój Tor już działa na tym komputerze")
    service = directory / "service"
    start_tor(directory, [
        "SocksPort 0",
        f'HiddenServiceDir "{service}"',
        f"HiddenServicePort {port} 127.0.0.1:{port}",
    ])
    return (service / "hostname").read_text().strip()


def start_tor_client():
    """Zwraca ścieżkę do gniazda SOCKS własnego procesu Tora."""
    temporary = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    atexit.register(temporary.cleanup)
    # Ścieżka gniazda ma limit ok. 100 znaków, stąd krótki katalog tymczasowy.
    path = pathlib.Path(temporary.name) / "socks"
    # Drugi klient na tym samym komputerze dostaje też tymczasowe dane Tora.
    directory = tor_directory("client") or pathlib.Path(temporary.name)
    start_tor(directory, [f'SocksPort unix:"{path}"'])
    return str(path)


def read_exactly(sock, size):
    data = b""
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise ConnectionError("połączenie zamknięte")
        data += part
    return data


def connect_onion(socks_path, address, port):
    """Łączy się z adresem .onion przez SOCKS5, w razie potrzeby ponawiając."""
    deadline = time.monotonic() + TOR_CONNECT_TIME
    while True:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(max(1, deadline - time.monotonic()))
            sock.connect(socks_path)
            sock.sendall(b"\x05\x01\x00")
            if read_exactly(sock, 2) != b"\x05\x00":
                raise ConnectionError("Tor odrzucił połączenie")
            name = address.encode()
            sock.sendall(b"\x05\x01\x00\x03" + bytes([len(name)]) + name
                         + struct.pack(">H", port))
            _, status, _, kind = read_exactly(sock, 4)
            if status == 0:
                read_exactly(sock, {1: 4, 4: 16}[kind] + 2)
                sock.settimeout(TOR_LOGIN_TIMEOUT)
                return sock
        except OSError:
            sock.close()
            if time.monotonic() >= deadline:
                raise
        else:
            sock.close()
        if time.monotonic() + 3 >= deadline:
            raise ConnectionError("pokój nie odpowiada (zły adres albo wyłączony)")
        time.sleep(3)


# --- serwer ----------------------------------------------------------------

async def read_frame(reader):
    return await reader.readexactly(frame_length(await reader.readexactly(4)))


@dataclass(eq=False)
class Member:
    nick: str
    writer: asyncio.StreamWriter
    box: Box
    admin: bool
    kicked: bool = False

    def send(self, message):
        if self.writer.is_closing():
            return
        if self.writer.transport.get_write_buffer_size() > MAX_BACKLOG:
            self.writer.transport.abort()
            return
        self.writer.write(self.box.seal(message))

    def info(self, text):
        self.send({"t": "info", "text": text})


@dataclass(eq=False)
class Transfer:
    id: str
    sender: Member
    receiver: Member
    running: bool = False
    in_flight: int = 0


class Room:
    def __init__(self, password, log=print, login_timeout=LOGIN_TIMEOUT):
        self.salt = os.urandom(SALT_LEN)
        self.key = room_key(password, self.salt)
        self.admin_token = secrets.token_bytes(32)
        self.members = {}  # nick.casefold() -> Member
        self.transfers = {}  # id -> Transfer
        self.banned = set()
        self.locked = False
        self.connections = 0
        self.log = log
        self.login_timeout = login_timeout

    def broadcast(self, message):
        for member in list(self.members.values()):
            member.send(message)

    def announce(self, text):
        self.broadcast({"t": "info", "text": text})

    def find_member(self, nick):
        return self.members.get(str(nick).casefold())

    async def handle(self, reader, writer):
        if self.connections >= MAX_CONNECTIONS:
            writer.close()
            return
        self.connections += 1
        address = writer.get_extra_info("peername")[0]
        member = None
        try:
            enable_keepalive(writer.get_extra_info("socket"))
            member, incoming = await self.login(reader, writer, address)
            if member:
                await self.chat(member, reader, incoming)
        except (ProtocolError, OSError, asyncio.IncompleteReadError,
                TimeoutError):
            pass
        finally:
            self.connections -= 1
            if member:
                del self.members[member.nick.casefold()]
                self.log(f"[-] {member.nick} ({address})")
                for transfer in list(self.transfers.values()):
                    if member in (transfer.sender, transfer.receiver):
                        self.finish(transfer, f"{member.nick} wychodzi")
                if not member.kicked:
                    self.announce(f"{member.nick} wychodzi")
            writer.close()

    async def login(self, reader, writer, address):
        async with asyncio.timeout(self.login_timeout):
            private = X25519PrivateKey.generate()
            server_public = private.public_key().public_bytes_raw()
            writer.write(pack(MAGIC + self.salt + server_public))
            client_public = await read_frame(reader)
            if len(client_public) != PUBLIC_LEN:
                raise ProtocolError("nieprawidłowe powitanie")
            keys = (self.key, shared_secret(private, client_public),
                    server_public, client_public)
            incoming = Box(*keys, b"c2s")
            outgoing = Box(*keys, b"s2c")
            proof = await read_frame(reader)

        try:
            hello = incoming.open(proof)
        except ProtocolError:
            self.log(f"[!] złe hasło ({address})")
            await asyncio.sleep(BAD_PASSWORD_DELAY)
            raise

        nick = str(hello.get("nick", ""))
        # Adres nic nie mówi o tym, kto jest adminem: przez Tor każdy
        # przychodzi z 127.0.0.1. Decyduje klucz z komputera, na którym
        # działa pokój.
        admin = hmac.compare_digest(
            str(hello.get("admin", "")).encode("utf-8", "replace"),
            admin_proof(self.admin_token, server_public, client_public).encode(),
        )
        reason = None
        if not NICK_RE.fullmatch(nick):
            reason = "nieprawidłowy nick"
        elif self.find_member(nick):
            reason = "ten nick jest zajęty"
        elif nick.casefold() in self.banned and not admin:
            reason = "ten nick jest zablokowany"
        elif self.locked and not admin:
            reason = "pokój jest zamknięty dla nowych osób"
        if reason:
            writer.write(outgoing.seal({"t": "denied", "text": reason}))
            await writer.drain()
            return None, None

        member = Member(nick, writer, outgoing, admin)
        member.send({"t": "welcome", "admin": admin})
        self.members[nick.casefold()] = member
        self.log(f"[+] {nick} ({address}){' admin' if admin else ''}")
        self.announce(f"{nick} wchodzi")
        return member, incoming

    async def chat(self, member, reader, incoming):
        actions = {
            "msg": self.on_msg, "pm": self.on_pm, "who": self.on_who,
            "offer": self.on_offer, "accept": self.on_accept,
            "refuse": self.on_refuse, "cancel": self.on_cancel,
            "chunk": self.on_chunk, "ack": self.on_ack, "done": self.on_done,
        }
        admin_actions = {
            "kick": self.on_kick, "ban": self.on_ban, "unban": self.on_unban,
            "lock": self.on_lock,
        }
        while not member.kicked:
            message = incoming.open(await read_frame(reader))
            if member.kicked:
                break
            kind = str(message.get("t"))
            if kind in admin_actions:
                if member.admin:
                    admin_actions[kind](member, message)
                else:
                    member.info("tę komendę ma tylko admin pokoju")
            elif kind in actions:
                actions[kind](member, message)
            await member.writer.drain()

    # rozmowa

    def on_msg(self, member, message):
        text = clean(message.get("text", "")).strip()
        if text:
            self.broadcast({"t": "msg", "nick": member.nick,
                            "admin": member.admin, "text": text})

    def on_pm(self, member, message):
        text = clean(message.get("text", "")).strip()
        target = self.find_member(message.get("to"))
        if not target:
            member.info("nie ma takiej osoby w pokoju")
        elif target is member:
            member.info("to Ty")
        elif text:
            private = {"t": "pm", "nick": member.nick, "to": target.nick,
                       "text": text}
            target.send(private)
            member.send(private)

    def on_who(self, member, message):
        nicks = sorted(("@" if other.admin else "") + other.nick
                       for other in self.members.values())
        member.info("w pokoju: " + ", ".join(nicks)
                    + (" (wejście zamknięte)" if self.locked else ""))

    # admin

    def remove(self, admin, target, verb):
        target.send({"t": "kicked", "text": f"{admin.nick} {verb} Cię z pokoju"})
        target.kicked = True
        target.writer.close()
        # Gdy klient nie odbiera danych, zwykłe zamknięcie nigdy się nie skończy.
        asyncio.get_running_loop().call_later(5, target.writer.transport.abort)
        self.announce(f"{admin.nick} {verb} {target.nick}")

    def on_kick(self, member, message):
        target = self.find_member(message.get("nick"))
        if not target:
            member.info("nie ma takiej osoby w pokoju")
        elif target.admin:
            member.info("nie można wyrzucić admina")
        else:
            self.remove(member, target, "wyrzuca")

    def on_ban(self, member, message):
        nick = str(message.get("nick", ""))
        target = self.find_member(nick)
        if not NICK_RE.fullmatch(nick):
            member.info("nieprawidłowy nick")
        elif target and target.admin:
            member.info("nie można zablokować admina")
        else:
            self.banned.add(nick.casefold())
            if target:
                self.remove(member, target, "blokuje")
            else:
                member.info(f"nick {nick} jest zablokowany")

    def on_unban(self, member, message):
        nick = str(message.get("nick", "")).casefold()
        found = nick in self.banned
        self.banned.discard(nick)
        member.info("nick odblokowany" if found else "ten nick nie był zablokowany")

    def on_lock(self, member, message):
        self.locked = message.get("on") is True
        self.announce(f"{member.nick} "
                      f"{'zamyka' if self.locked else 'otwiera'} wejście do pokoju")

    # pliki

    def finish(self, transfer, text, ok=False):
        self.transfers.pop(transfer.id, None)
        for member in (transfer.sender, transfer.receiver):
            member.send({"t": "end", "id": transfer.id, "ok": ok, "text": text})

    def transfer_for(self, message, **role):
        """Zwraca transfer tylko wtedy, gdy ta osoba ma w nim podaną rolę."""
        transfer = self.transfers.get(str(message.get("id")))
        if transfer and all(getattr(transfer, name) is member
                            for name, member in role.items()):
            return transfer
        return None

    def on_offer(self, member, message):
        target = self.find_member(message.get("to"))
        size = message.get("size")
        problem = None
        if not target:
            problem = "nie ma takiej osoby w pokoju"
        elif target is member:
            problem = "nie możesz wysłać pliku do siebie"
        elif type(size) is not int or not 0 < size <= MAX_FILE:
            problem = "nieprawidłowy rozmiar pliku"
        elif any(t.sender is member for t in self.transfers.values()):
            problem = "najpierw dokończ poprzedni plik"
        if problem:
            member.send({"t": "end", "id": "", "ok": False, "text": problem})
            return
        transfer = Transfer(secrets.token_hex(8), member, target)
        self.transfers[transfer.id] = transfer
        member.send({"t": "offered", "id": transfer.id})
        target.send({"t": "offer", "id": transfer.id, "nick": member.nick,
                     "name": clean(message.get("name", ""))[:200], "size": size})

    def on_accept(self, member, message):
        transfer = self.transfer_for(message, receiver=member)
        if not transfer or transfer.running:
            return
        if any(t.running and t.receiver is member
               for t in self.transfers.values()):
            member.info("najpierw poczekaj na koniec poprzedniego pliku")
            return
        transfer.running = True
        transfer.receiver.send({"t": "start", "id": transfer.id})
        transfer.sender.send({"t": "start", "id": transfer.id})

    def on_refuse(self, member, message):
        if transfer := self.transfer_for(message, receiver=member):
            self.finish(transfer, f"{member.nick} odrzuca plik")

    def on_cancel(self, member, message):
        transfer = (self.transfer_for(message, sender=member)
                    or self.transfer_for(message, receiver=member))
        if transfer:
            self.finish(transfer, f"{member.nick} przerywa wysyłanie")

    def on_chunk(self, member, message):
        transfer = self.transfer_for(message, sender=member)
        data = message.get("data")
        if not transfer or not transfer.running:
            return
        transfer.in_flight += 1
        if (transfer.in_flight > WINDOW or not isinstance(data, str)
                or not data.isascii() or len(data) > MAX_CHUNK_TEXT):
            self.finish(transfer, "błąd wysyłania")
            return
        transfer.receiver.send({"t": "chunk", "id": transfer.id, "data": data})

    def on_ack(self, member, message):
        transfer = self.transfer_for(message, receiver=member)
        if transfer and transfer.in_flight > 0:
            transfer.in_flight -= 1
            transfer.sender.send({"t": "ack", "id": transfer.id})

    def on_done(self, member, message):
        transfer = self.transfer_for(message, receiver=member)
        if transfer and transfer.running:
            self.finish(transfer, f"{member.nick} ma już plik", ok=True)


def publish_admin_token(token, port):
    """Zapisuje klucz admina tak, by odczytał go tylko ten użytkownik."""
    path = data_directory() / f"admin-{port}"
    path.unlink(missing_ok=True)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(token)
    atexit.register(path.unlink, missing_ok=True)


def read_admin_token(port):
    try:
        return (data_directory() / f"admin-{port}").read_bytes()
    except OSError:
        return None


def local_address():
    """Adres w sieci lokalnej. Połączenie UDP niczego nie wysyła."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        except OSError:
            return "127.0.0.1"


async def serve(password, listener, invite, login_timeout):
    room = Room(password, login_timeout=login_timeout,
                log=lambda text: print(f"{GREEN}{text}{RESET}", flush=True))
    server = await asyncio.start_server(room.handle, sock=listener)
    publish_admin_token(room.admin_token, listener.getsockname()[1])
    print(invite, flush=True)
    async with server:
        await server.serve_forever()


def choose_password():
    print(f"{DIM}Enter bez wpisywania losuje mocne hasło{RESET}")
    while True:
        password = getpass.getpass("hasło pokoju: ")
        if not password:
            password = random_password()
            print(f"{GREEN}[+] hasło: {BRIGHT}{password}{RESET}")
            return password
        problem = password_problem(password)
        if not problem and getpass.getpass("powtórz hasło: ") != password:
            problem = "hasła się różnią"
        if not problem:
            return password
        print(f"{RED}[-] {problem}{RESET}")


def host(args):
    password = choose_password()
    bind = "127.0.0.1" if args.tor else args.bind
    # Port zajmujemy przed startem Tora, żeby adres .onion nigdy nie wskazał
    # innego programu działającego na tym komputerze.
    family = socket.AF_INET6 if ":" in bind else socket.AF_INET
    listener = socket.create_server((bind, args.port), family=family)
    if args.tor:
        address = start_onion_service(args.port)
    else:
        address = local_address() if bind == "0.0.0.0" else bind
    own = "127.0.0.1" if bind == "0.0.0.0" else bind
    suffix = "" if args.port == PORT else f" --port {args.port}"
    note = ("    adres .onion może zacząć działać dopiero po minucie\n"
            if args.tor else "")
    invite = (f"{BRIGHT}[+] pokój działa{RESET}{GREEN}\n"
              f"    ty:    python3 nullroom.py join {own}{suffix}   (admin)\n"
              f"    inni:  python3 nullroom.py join {address}{suffix}\n"
              f"{note}    Ctrl+C zamyka pokój{RESET}")
    asyncio.run(serve(password, listener, invite,
                      TOR_LOGIN_TIMEOUT if args.tor else LOGIN_TIMEOUT))


# --- klient ----------------------------------------------------------------

class Client:
    def __init__(self, address, port, socks_path=None):
        self.send_lock = threading.Lock()
        self.admin = False
        if socks_path:
            self.sock = connect_onion(socks_path, address, port)
        else:
            self.sock = socket.create_connection((address, port), timeout=10)
            enable_keepalive(self.sock)

    def _read_frame(self):
        length = frame_length(read_exactly(self.sock, 4))
        return read_exactly(self.sock, length)

    def login(self, nick, password, admin_token=None):
        """Zwraca None, gdy się udało, albo powód odmowy."""
        try:
            hello = self._read_frame()
        except ConnectionError:
            return "pokój jest pełny"
        if hello.startswith(b"CZAT") and not hello.startswith(MAGIC):
            raise ProtocolError("pokój używa innej wersji programu")
        if (len(hello) != len(MAGIC) + SALT_LEN + PUBLIC_LEN
                or not hello.startswith(MAGIC)):
            raise ProtocolError("to nie jest serwer tego czatu")
        salt = hello[len(MAGIC):-PUBLIC_LEN]
        server_public = hello[-PUBLIC_LEN:]
        private = X25519PrivateKey.generate()
        client_public = private.public_key().public_bytes_raw()
        keys = (room_key(password, salt), shared_secret(private, server_public),
                server_public, client_public)
        self._out = Box(*keys, b"c2s")
        self._in = Box(*keys, b"s2c")
        hello = {"nick": nick}
        if admin_token:
            hello["admin"] = admin_proof(admin_token, server_public, client_public)
        self.sock.sendall(pack(client_public) + self._out.seal(hello))
        try:
            answer = self.receive()
        except ConnectionError:
            return "złe hasło"
        if answer.get("t") != "welcome":
            return clean(answer.get("text", "odmowa"))
        self.admin = answer.get("admin") is True
        self.sock.settimeout(None)
        return None

    def send(self, message):
        # Czat i wysyłanie pliku działają w różnych wątkach, a ramki muszą
        # wyjść w kolejności liczników.
        with self.send_lock:
            self.sock.sendall(self._out.seal(message))

    def receive(self):
        return self._in.open(self._read_frame())


class Screen:
    """Wypisuje wiadomości nad linią, w której użytkownik właśnie pisze."""

    PROMPT = "> "

    def __init__(self):
        import readline
        self.readline = readline
        self.lock = threading.Lock()
        self.typing = False
        self.starting = False
        # Hook działa tuż po narysowaniu promptu. Blokada trzymana do tego
        # momentu sprawia, że żadna wiadomość nie wejdzie w środek rysowania.
        readline.set_pre_input_hook(self._prompt_ready)

    def _prompt_ready(self):
        self.typing = True
        self._release()

    def _release(self):
        if self.starting:
            self.starting = False
            self.lock.release()

    def _rows(self, text):
        columns = shutil.get_terminal_size().columns
        return (len(self.PROMPT) + len(text)) // columns

    def ask(self):
        self.lock.acquire()
        self.starting = True
        try:
            text = input(f"\001{BRIGHT}\002{self.PROMPT}\001{RESET}\002")
            with self.lock:
                self.typing = False
                # Serwer odeśle tę wiadomość z nickiem, więc echo znika.
                sys.stdout.write(f"\033[{self._rows(text) + 1}A\r\033[J")
                sys.stdout.flush()
            return text
        finally:
            self.typing = False
            self._release()

    def show(self, line):
        with self.lock:
            if not self.typing:
                print(line, flush=True)
                return
            draft = self.readline.get_line_buffer()
            rows = self._rows(draft)
            up = f"\033[{rows}A" if rows else ""
            sys.stdout.write(f"{up}\r\033[J{line}\n"
                             f"{BRIGHT}{self.PROMPT}{RESET}{draft}")
            sys.stdout.flush()


def type_out(text, color=GREEN):
    for char in text:
        print(f"{color}{char}{RESET}", end="", flush=True)
        time.sleep(0.02)
    print()


def nick_color(nick):
    """Ten sam nick ma u wszystkich ten sam kolor."""
    digest = hashlib.sha256(nick.casefold().encode()).digest()
    return f"\033[38;5;{NICK_COLORS[digest[0] % len(NICK_COLORS)]}m"


def human_size(size):
    for unit in ("B", "KB", "MB"):
        if size < 1024 or unit == "MB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def safe_name(name):
    """Nazwa od obcej osoby: bez ścieżek, ukrytych plików i dziwnych znaków."""
    name = re.sub(r'[/\\:*?"<>|]', "_", clean(name)).strip(" .")
    stem, suffix = os.path.splitext(name)
    suffix = suffix[:16]
    while len((stem + suffix).encode()) > 150:
        stem = stem[:-1]
    return stem + suffix or "plik"


class Outgoing:
    def __init__(self, handle, name, size):
        self.id = ""  # nadaje go serwer
        self.handle = handle
        self.name = name
        self.size = size
        self.started = False
        self.stopped = threading.Event()
        self.slots = threading.Semaphore(WINDOW)

    def stop(self):
        self.stopped.set()
        self.slots.release()  # budzi wątek czekający na potwierdzenie
        if not self.started:
            self.handle.close()


class Incoming:
    """Plik w trakcie odbierania. Do końca ma rozszerzenie .part."""

    def __init__(self, offer):
        self.id = offer["id"]
        self.nick = offer["nick"]
        self.name = offer["name"]
        self.size = offer["size"]
        self.received = 0
        DOWNLOADS.mkdir(mode=0o700, exist_ok=True)
        self.part = DOWNLOADS / f".{secrets.token_hex(8)}.part"
        self.handle = open(self.part, "xb", opener=lambda path, flags:
                           os.open(path, flags, 0o600))

    def write(self, data):
        if self.received + len(data) > self.size:
            raise ValueError("więcej danych, niż zapowiedziano")
        self.handle.write(data)
        self.received += len(data)

    def save(self):
        """Nadaje ostateczną nazwę, nigdy nie nadpisując innego pliku."""
        self.handle.close()
        stem, suffix = os.path.splitext(self.name)
        number = 0
        while True:
            extra = f" ({number})" if number else ""
            path = DOWNLOADS / f"{stem}{extra}{suffix}"
            try:
                open(path, "xb").close()
            except FileExistsError:
                number += 1
                continue
            os.replace(self.part, path)
            return path

    def discard(self):
        self.handle.close()
        self.part.unlink(missing_ok=True)


HELP = """komendy:
  /kto                   kto jest w pokoju (@ to admin)
  /msg nick tekst        prywatna wiadomość
  /plik nick ścieżka     wyślij plik jednej osobie
  /przyjmij nick         odbierz plik od tej osoby
  /odrzuc nick           nie odbieraj pliku
  /przerwij              przerwij wysyłanie i odbieranie
  /dzwiek                włącz lub wyłącz dźwięk
  /czysc                 wyczyść ekran
  /wyjdz                 koniec"""
ADMIN_HELP = """
admin:
  /kick nick             wyrzuć (może wrócić)
  /ban nick, /unban nick zablokuj lub odblokuj nick
  /lock, /unlock         zamknij lub otwórz wejście dla nowych osób"""


class Chat:
    """Łączy ekran z serwerem. listen() działa w osobnym wątku."""

    def __init__(self, client, screen, nick):
        self.client = client
        self.screen = screen
        self.nick = nick
        self.sound = True
        self.offers = {}  # id -> propozycja pliku
        self.outgoing = None
        self.incoming = None

    # ekran

    def show(self, text, ring=False):
        bell = "\a" if ring and self.sound else ""
        clock = time.strftime("%H:%M")
        self.screen.show(f"{bell}{DIM}{clock}{RESET} {text}")

    def info(self, text, ring=False):
        self.show(f"{DIM}[*] {text}{RESET}", ring)

    def error(self, text):
        self.show(f"{RED}[-] {text}{RESET}")

    def name(self, nick, admin=False):
        color = BRIGHT if nick == self.nick else nick_color(nick)
        return f"{color}<{'@' if admin else ''}{nick}>{RESET}"

    # wiadomości z serwera

    def handle(self, message):
        kind = message.get("t")
        text = clean(message.get("text", ""))
        nick = clean(message.get("nick", "?"))
        file_id = message.get("id")
        if kind == "msg":
            self.show(f"{self.name(nick, message.get('admin') is True)} "
                      f"{GREEN}{text}{RESET}", ring=nick != self.nick)
        elif kind == "pm":
            if nick == self.nick:
                other = clean(message.get("to", "?"))
                head = f"[prywatnie do {other}]"
            else:
                head = f"[prywatnie od {nick}]"
            self.show(f"{MAGENTA}{head}{RESET} {GREEN}{text}{RESET}",
                      ring=nick != self.nick)
        elif kind == "info":
            self.info(text)
        elif kind == "offer":
            self.on_offer(message, nick)
        elif kind == "offered":
            if self.outgoing:
                self.outgoing.id = file_id
        elif kind == "start":
            self.on_start(file_id)
        elif kind == "chunk":
            self.on_chunk(file_id, message.get("data"))
        elif kind == "ack":
            if self.outgoing and self.outgoing.id == file_id:
                self.outgoing.slots.release()
        elif kind == "end":
            self.on_end(file_id, message.get("ok") is True, text)

    # pliki

    def on_offer(self, message, nick):
        offer = {"id": message["id"], "nick": nick,
                 "name": safe_name(message.get("name", "")),
                 "size": message["size"]}
        self.offers[offer["id"]] = offer
        self.info(f"{nick} chce Ci wysłać plik: {offer['name']} "
                  f"({human_size(offer['size'])}). "
                  f"/przyjmij {nick} albo /odrzuc {nick}", ring=True)

    def on_start(self, file_id):
        if self.outgoing and self.outgoing.id == file_id:
            self.outgoing.started = True
            self.info(f"wysyłam {self.outgoing.name}...")
            threading.Thread(target=self.send_file, args=(self.outgoing,),
                             daemon=True).start()
        elif offer := self.offers.pop(file_id, None):
            try:
                self.incoming = Incoming(offer)
                self.info(f"odbieram {offer['name']}...")
            except OSError as error:
                self.error(f"nie mogę zapisać pliku: {error.strerror}")
                self.client.send({"t": "cancel", "id": file_id})

    def send_file(self, outgoing):
        left = outgoing.size
        try:
            with outgoing.handle:
                while left:
                    outgoing.slots.acquire()
                    if outgoing.stopped.is_set():
                        return
                    data = outgoing.handle.read(min(CHUNK, left))
                    if not data:
                        raise OSError("plik zmienił się w trakcie wysyłania")
                    left -= len(data)
                    self.client.send({"t": "chunk", "id": outgoing.id,
                                      "data": base64.b64encode(data).decode()})
                    self.progress(outgoing.size, outgoing.size - left, len(data))
        except OSError as error:
            self.error(f"wysyłanie przerwane: {error}")
            with contextlib.suppress(OSError):
                self.client.send({"t": "cancel", "id": outgoing.id})

    def progress(self, size, done, step):
        """Dla większych plików pokazuje 25, 50 i 75%."""
        quarter = done * 4 // size
        if size > 1024 * 1024 and quarter < 4 and (done - step) * 4 // size < quarter:
            self.info(f"plik: {quarter * 25}%")

    def on_chunk(self, file_id, data):
        incoming = self.incoming
        if not incoming or incoming.id != file_id:
            return
        try:
            data = base64.b64decode(data, validate=True)
            incoming.write(data)
            self.client.send({"t": "ack", "id": file_id})
            self.progress(incoming.size, incoming.received, len(data))
            if incoming.received == incoming.size:
                path = incoming.save()
                self.incoming = None
                self.client.send({"t": "done", "id": file_id})
                self.show(f"{BRIGHT}[+] zapisano: {path}{RESET}", ring=True)
        except (OSError, ValueError, TypeError) as error:
            self.incoming = None
            incoming.discard()
            self.error(f"odbieranie przerwane: {error}")
            self.client.send({"t": "cancel", "id": file_id})

    def on_end(self, file_id, ok, text):
        outgoing, incoming = self.outgoing, self.incoming
        if outgoing and outgoing.id == file_id:
            self.outgoing = None
            outgoing.stop()
        elif incoming and incoming.id == file_id:
            self.incoming = None
            incoming.discard()
        elif not self.offers.pop(file_id, None):
            return
        if ok:
            self.show(f"{BRIGHT}[+] {text}{RESET}")
        else:
            self.info(f"plik: {text}")

    def offer_file(self, nick, raw):
        if self.outgoing:
            self.error("najpierw dokończ poprzedni plik (/przerwij)")
            return
        # Terminal po przeciągnięciu pliku dodaje cudzysłowy lub ukośniki.
        with contextlib.suppress(ValueError):
            if len(parts := shlex.split(raw)) == 1:
                raw = parts[0]
        path = pathlib.Path(raw).expanduser()
        if not path.is_file():
            self.error(f"nie ma takiego pliku: {path}")
            return
        try:
            handle = open(path, "rb")
        except OSError as error:
            self.error(f"nie mogę otworzyć pliku: {error.strerror}")
            return
        size = os.fstat(handle.fileno()).st_size
        if not 0 < size <= MAX_FILE:
            handle.close()
            self.error(f"plik musi mieć od 1 B do {human_size(MAX_FILE)}")
            return
        self.outgoing = Outgoing(handle, clean(path.name), size)
        self.client.send({"t": "offer", "to": nick, "size": size,
                          "name": self.outgoing.name})
        self.info(f"proponuję {nick} plik {self.outgoing.name} "
                  f"({human_size(size)})")

    def answer_offer(self, nick, answer):
        for offer in list(self.offers.values()):
            if offer["nick"].casefold() == nick.casefold():
                self.client.send({"t": answer, "id": offer["id"]})
                return
        self.error("ta osoba nie wysyła Ci pliku")

    def cancel_files(self):
        active = [item for item in (self.outgoing, self.incoming) if item]
        for item in active:
            self.client.send({"t": "cancel", "id": item.id})
        if not active:
            self.error("nic się teraz nie wysyła")

    def cleanup(self):
        if self.incoming:
            self.incoming.discard()

    # komendy

    def command(self, line):
        """Zwraca False, gdy trzeba zakończyć czat."""
        word, _, rest = line.partition(" ")
        rest = rest.strip()
        nick, _, tail = rest.partition(" ")
        nick, tail = nick.lstrip("@"), tail.strip()
        send = self.client.send
        if len(line) > MAX_TEXT:
            self.error(f"za długa wiadomość (limit {MAX_TEXT} znaków)")
        elif not line.startswith("/"):
            if line:
                send({"t": "msg", "text": line})
        elif word == "/wyjdz":
            return False
        elif word == "/kto":
            send({"t": "who"})
        elif word == "/msg" and tail:
            send({"t": "pm", "to": nick, "text": tail})
        elif word == "/plik" and tail:
            self.offer_file(nick, tail)
        elif word == "/przyjmij" and nick:
            self.answer_offer(nick, "accept")
        elif word == "/odrzuc" and nick:
            self.answer_offer(nick, "refuse")
        elif word == "/przerwij":
            self.cancel_files()
        elif word == "/dzwiek":
            self.sound = not self.sound
            self.info(f"dźwięk {'włączony' if self.sound else 'wyłączony'}")
        elif word == "/czysc":
            with self.screen.lock:
                print("\033[2J\033[H", end="", flush=True)
        elif word in ("/kick", "/ban", "/unban") and nick:
            send({"t": word[1:], "nick": nick})
        elif word in ("/lock", "/unlock"):
            send({"t": "lock", "on": word == "/lock"})
        else:
            admin_help = ADMIN_HELP if self.client.admin else ""
            self.screen.show(f"{DIM}{HELP}{admin_help}{RESET}")
        return True


def leave(code):
    """Kończy proces od razu, także gdy inny wątek czeka w input()."""
    with contextlib.suppress(Exception):
        atexit._run_exitfuncs()  # zatrzymuje Tora i usuwa niepełne pliki
    os._exit(code)


def join(args):
    if not (sys.stdin.isatty() and sys.stdout.isatty()):
        sys.exit("[-] czat trzeba uruchomić w terminalu")
    address = args.address.strip().lower()
    onion = address.endswith(".onion")
    if onion and not ONION_RE.fullmatch(address):
        sys.exit("[-] nieprawidłowy adres .onion (ma 56 znaków przed kropką)")
    nick = input("nick: ").strip()
    if not NICK_RE.fullmatch(nick):
        sys.exit("[-] nick: 1-16 liter, cyfr, _ lub -")
    password = getpass.getpass("hasło: ")

    print()
    type_out(f"[*] łączenie z {address}:{args.port}...")
    try:
        socks_path = start_tor_client() if onion else None
        client = Client(address, args.port, socks_path)
        reason = client.login(nick, password, read_admin_token(args.port))
    except (OSError, ProtocolError, TorError) as error:
        sys.exit(f"{RED}[-] nie udało się połączyć: {error}{RESET}")
    if reason:
        sys.exit(f"{RED}[-] odmowa dostępu: {reason}{RESET}")
    type_out("[+] dostęp przyznany" + (" (admin)" if client.admin else ""), BRIGHT)
    print(f"{DIM}    /pomoc pokazuje komendy{RESET}\n")

    import termios
    terminal = termios.tcgetattr(sys.stdin)
    chat = Chat(client, Screen(), nick)
    atexit.register(chat.cleanup)

    def listen():
        reason = "połączenie zerwane"
        try:
            while True:
                message = client.receive()
                if message.get("t") == "kicked":
                    reason = clean(message.get("text", reason))
                    break
                chat.handle(message)
        except (OSError, ProtocolError):
            pass
        finally:
            # Główny wątek czeka w input(), więc kończymy cały proces stąd.
            chat.error(reason)
            termios.tcsetattr(sys.stdin, termios.TCSANOW, terminal)
            sys.stdout.write("\r\033[J")
            sys.stdout.flush()
            leave(1)

    threading.Thread(target=listen, daemon=True).start()

    while True:
        try:
            if not chat.command(chat.screen.ask().strip()):
                break
        except EOFError:
            break
        except OSError:
            time.sleep(1)  # listen() wypisze powód i zakończy program
            break
    print(f"{GREEN}[*] rozłączono{RESET}", flush=True)
    leave(0)


# --- start -----------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Szyfrowany czat w terminalu")
    commands = parser.add_subparsers(dest="command", required=True)

    host_parser = commands.add_parser("host", help="uruchom pokój")
    host_parser.add_argument("--bind", default="0.0.0.0",
                             help="adres nasłuchu (127.0.0.1 = tylko ten komputer)")
    host_parser.add_argument("--tor", action="store_true",
                             help="udostępnij pokój przez internet (Tor)")
    host_parser.set_defaults(run=host)

    join_parser = commands.add_parser("join", help="wejdź do pokoju")
    join_parser.add_argument("address", help="adres osoby, która ma pokój")
    join_parser.set_defaults(run=join)

    for sub in (host_parser, join_parser):
        sub.add_argument("--port", type=int, default=PORT)

    args = parser.parse_args()
    # Zamknięcie okna terminala też ma posprzątać pliki i zatrzymać Tora.
    for number in (signal.SIGHUP, signal.SIGTERM):
        if signal.getsignal(number) != signal.SIG_IGN:  # nohup ma działać
            signal.signal(number, lambda *_: sys.exit(1))
    try:
        args.run(args)
    except KeyboardInterrupt:
        print(f"\n{GREEN}[*] koniec{RESET}")
    except (OSError, TorError) as error:
        sys.exit(f"{RED}[-] {error}{RESET}")


if __name__ == "__main__":
    main()
