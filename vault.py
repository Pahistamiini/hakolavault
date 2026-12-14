import base64
import csv
import ctypes
import json
import os
import secrets
import shutil
import string
import sys
import tkinter as tk
from datetime import datetime, timezone
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from PIL import Image, ImageTk

APP_TITLE = "Hakola Vault v0.5.0"
PBKDF2_ITERATIONS = 480_000
SALT_SIZE = 16


def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(filename: str) -> str:
    base_path = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base_path, filename)


VAULT_FILE = os.path.join(get_base_dir(), "hakola_vault.local.dat")


def derive_key(master_password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(master_password.encode("utf-8")))


def encrypt_entries(entries: list[dict], master_password: str, existing_salt: bytes | None = None) -> bytes:
    salt = existing_salt if existing_salt is not None else os.urandom(SALT_SIZE)
    key = derive_key(master_password, salt)
    token = Fernet(key).encrypt(json.dumps(entries, ensure_ascii=False).encode("utf-8"))
    return salt + token


def decrypt_entries(blob: bytes, master_password: str) -> tuple[list[dict], bytes]:
    if len(blob) <= SALT_SIZE:
        raise ValueError("Virheellinen tai vioittunut holvitiedosto.")
    salt = blob[:SALT_SIZE]
    token = blob[SALT_SIZE:]
    key = derive_key(master_password, salt)
    try:
        plain = Fernet(key).decrypt(token)
    except InvalidToken as exc:
        raise ValueError("Väärä pääsalasana tai vioittunut holvitiedosto.") from exc
    data = json.loads(plain.decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Holvin tietorakenne on virheellinen.")
    return data, salt


def generate_quick_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*()-_=+"
    guaranteed = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice("!@#$%^&*()-_=+"),
    ]
    rest = [secrets.choice(alphabet) for _ in range(max(0, length - len(guaranteed)))]
    combined = guaranteed + rest
    secrets.SystemRandom().shuffle(combined)
    return "".join(combined)


def _pick_column(row_lower: dict[str, str], candidates: list[str]) -> str:
    for col in candidates:
        if col in row_lower and row_lower[col].strip():
            return row_lower[col].strip()
    return ""


def _normalize_timestamp(raw_val: str, fallback: str) -> str:
    val = raw_val.strip()
    if not val:
        return fallback

    if val.isdigit():
        try:
            num = int(val)
            if num > 10_000_000_000:
                num = num // 1000
            dt = datetime.fromtimestamp(num, tz=timezone.utc).astimezone()
            return dt.strftime("%Y-%m-%d %H:%M")
        except (ValueError, OSError):
            return val

    cleaned = val.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is not None:
            dt = dt.astimezone()
        return dt.strftime("%Y-%m-%d %H:%M")
    except ValueError:
        pass

    formats = [
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d",
        "%d.%m.%Y %H:%M:%S",
        "%d.%m.%Y %H:%M",
        "%d.%m.%Y",
        "%m/%d/%Y %H:%M:%S",
        "%m/%d/%Y %H:%M",
        "%m/%d/%Y",
    ]
    for fmt in formats:
        try:
            dt = datetime.strptime(val, fmt)
            return dt.strftime("%Y-%m-%d %H:%M")
        except ValueError:
            continue

    return val


def parse_csv_entries(csv_path: str) -> list[dict]:
    imported: list[dict] = []
    now_str = datetime.now().strftime("%Y-%m-%d %H:%M")

    with open(csv_path, "r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames:
            raise ValueError("CSV-tiedostossa ei ole otsikkoriviä.")

        for raw_row in reader:
            row_lower = {
                (k or "").strip().lower(): (v or "")
                for k, v in raw_row.items()
            }

            service = _pick_column(row_lower, ["name", "title", "service", "palvelu", "kohde"])
            username = _pick_column(row_lower, ["username", "user", "login", "email", "käyttäjätunnus", "tunnus"])
            password = _pick_column(row_lower, ["password", "pass", "salasana"])
            url = _pick_column(row_lower, ["url", "website", "uri", "origin", "osoite"])
            notes = _pick_column(row_lower, ["note", "notes", "comment", "huomiot", "lisätiedot"])
            raw_date = _pick_column(
                row_lower,
                [
                    "updated",
                    "last_modified",
                    "last modified",
                    "modified",
                    "date",
                    "created",
                    "time_last_used",
                    "muokattu",
                    "päivämäärä",
                ],
            )

            if not service and url:
                service = url
            if not service and not username and not password:
                continue

            combined_notes = notes
            if url and url not in combined_notes and url != service:
                combined_notes = f"{url} | {combined_notes}".strip(" |")

            imported.append({
                "service": service or "(Nimetön)",
                "username": username,
                "password": password,
                "notes": combined_notes,
                "updated": _normalize_timestamp(raw_date, now_str),
            })

    return imported


def export_csv_entries(csv_path: str, entries: list[dict]) -> int:
    fieldnames = ["service", "username", "password", "notes", "updated"]
    count = 0
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        for item in entries:
            writer.writerow({
                "service": item.get("service", ""),
                "username": item.get("username", ""),
                "password": item.get("password", ""),
                "notes": item.get("notes", ""),
                "updated": item.get("updated", ""),
            })
            count += 1
    return count


class EntryDialog(ctk.CTkToplevel):
    def __init__(self, parent, title: str, initial: dict | None = None):
        super().__init__(parent)
        self.title(title)
        self.geometry("460x420")
        self.resizable(False, False)
        self.grab_set()

        self.result: dict | None = None
        initial = initial or {}

        ctk.CTkLabel(self, text="Palvelu / Kohde *", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20, pady=(16, 4))
        self.service_entry = ctk.CTkEntry(self, placeholder_text="esim. GitHub, Hetzner")
        self.service_entry.pack(fill="x", padx=20)
        self.service_entry.insert(0, initial.get("service", ""))

        ctk.CTkLabel(self, text="Käyttäjätunnus / Sähköposti", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20, pady=(12, 4))
        self.user_entry = ctk.CTkEntry(self, placeholder_text="tunnus tai osoite")
        self.user_entry.pack(fill="x", padx=20)
        self.user_entry.insert(0, initial.get("username", ""))

        ctk.CTkLabel(self, text="Salasana", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20, pady=(12, 4))
        pw_row = ctk.CTkFrame(self, fg_color="transparent")
        pw_row.pack(fill="x", padx=20)

        self.pw_entry = ctk.CTkEntry(pw_row, placeholder_text="salasana")
        self.pw_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.pw_entry.insert(0, initial.get("password", ""))

        ctk.CTkButton(pw_row, text="Arvo", width=70, command=self._on_generate).pack(side="left")

        ctk.CTkLabel(self, text="URL / Huomiot", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=20, pady=(12, 4))
        self.notes_entry = ctk.CTkEntry(self, placeholder_text="esim. https://... tai lisätieto")
        self.notes_entry.pack(fill="x", padx=20)
        self.notes_entry.insert(0, initial.get("notes", ""))

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=24)

        ctk.CTkButton(btn_row, text="Peruuta", fg_color="gray35", hover_color="gray25", command=self.destroy).pack(side="right", padx=(8, 0))
        ctk.CTkButton(btn_row, text="Tallenna", command=self._on_save).pack(side="right")

        self.service_entry.focus_set()

    def _on_generate(self):
        self.pw_entry.delete(0, tk.END)
        self.pw_entry.insert(0, generate_quick_password(20))

    def _on_save(self):
        service = self.service_entry.get().strip()
        if not service:
            messagebox.showwarning("Puuttuva tieto", "Anna vähintään palvelun tai kohteen nimi.", parent=self)
            return
        self.result = {
            "service": service,
            "username": self.user_entry.get().strip(),
            "password": self.pw_entry.get(),
            "notes": self.notes_entry.get().strip(),
            "updated": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        self.destroy()


class ChangePasswordDialog(ctk.CTkToplevel):
    def __init__(self, parent, current_password: str):
        super().__init__(parent)
        self.title("Vaihda pääsalasana")
        self.geometry("420x310")
        self.resizable(False, False)
        self.grab_set()

        self.current_password = current_password
        self.new_password: str | None = None

        ctk.CTkLabel(self, text="Nykyinen pääsalasana", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=24, pady=(18, 4))
        self.old_entry = ctk.CTkEntry(self, show="*")
        self.old_entry.pack(fill="x", padx=24)

        ctk.CTkLabel(self, text="Uusi pääsalasana (väh. 8 merkkiä)", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=24, pady=(12, 4))
        self.new1_entry = ctk.CTkEntry(self, show="*")
        self.new1_entry.pack(fill="x", padx=24)

        ctk.CTkLabel(self, text="Vahvista uusi pääsalasana", font=ctk.CTkFont(weight="bold")).pack(anchor="w", padx=24, pady=(12, 4))
        self.new2_entry = ctk.CTkEntry(self, show="*")
        self.new2_entry.pack(fill="x", padx=24)
        self.new2_entry.bind("<Return>", lambda _e: self._on_confirm())

        self.err_lbl = ctk.CTkLabel(self, text="", text_color="#ff6b6b", wraplength=370)
        self.err_lbl.pack(padx=24, pady=(8, 0))

        btn_row = ctk.CTkFrame(self, fg_color="transparent")
        btn_row.pack(fill="x", padx=24, pady=12)

        ctk.CTkButton(btn_row, text="Peruuta", fg_color="gray35", hover_color="gray25", command=self.destroy).pack(side="right", padx=(8, 0))
        ctk.CTkButton(btn_row, text="Vaihda", command=self._on_confirm).pack(side="right")

        self.old_entry.focus_set()

    def _on_confirm(self):
        old_pw = self.old_entry.get()
        new1 = self.new1_entry.get()
        new2 = self.new2_entry.get()

        if old_pw != self.current_password:
            self.err_lbl.configure(text="Nykyinen pääsalasana on väärin.")
            return
        if len(new1) < 8:
            self.err_lbl.configure(text="Uuden pääsalasanan on oltava vähintään 8 merkkiä.")
            return
        if new1 != new2:
            self.err_lbl.configure(text="Uudet pääsalasanat eivät täsmää.")
            return
        if new1 == old_pw:
            self.err_lbl.configure(text="Uuden pääsalasanan on erottava nykyisestä.")
            return

        self.new_password = new1
        self.destroy()


class HakolaVaultApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        if sys.platform == "win32":
            try:
                ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Hakola.HakolaVault.0.5.0")
            except Exception:
                pass

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        self.geometry("1120x550")
        self.minsize(820, 460)

        self.master_password: str | None = None
        self.salt: bytes | None = None
        self.entries: list[dict] = []
        self.selected_indices: list[int] = []
        self.reveal_passwords = False
        self.dirty = False
        self.sort_col: str = "service"
        self.sort_desc: bool = False
        self._icon_photo: ImageTk.PhotoImage | None = None
        self._hicon_big = None
        self._hicon_small = None

        self.protocol("WM_DELETE_WINDOW", self._on_close_requested)

        self.lock_frame = ctk.CTkFrame(self)
        self.vault_frame = ctk.CTkFrame(self)

        self._setup_table_style()
        self._build_lock_ui()
        self._build_vault_ui()
        self._show_lock_screen()

        self._apply_app_icon()
        self.after(200, self._apply_app_icon)
        self.after(800, self._apply_app_icon)
        if sys.platform == "win32":
            self.after(50, lambda: self.state("zoomed"))

    def _mark_dirty(self, value: bool = True):
        self.dirty = value
        self.title(f"{APP_TITLE} *" if self.dirty else APP_TITLE)

    def _on_close_requested(self):
        if self.master_password and self.dirty:
            choice = messagebox.askyesnocancel(
                "Tallentamattomia muutoksia",
                "Holvissa on tallentamattomia muutoksia.\nHaluatko tallentaa ne ennen sulkemista?",
                parent=self,
            )
            if choice is None:
                return
            if choice is True and not self._save_vault():
                return
        self.destroy()

    def _apply_app_icon(self):
        icon_path = get_resource_path("vault.ico")
        if not os.path.exists(icon_path):
            return

        self.update_idletasks()

        try:
            self.iconbitmap(default=icon_path)
        except Exception:
            pass
        try:
            self.wm_iconbitmap(icon_path)
        except Exception:
            pass
        try:
            img = Image.open(icon_path).resize((32, 32), Image.Resampling.LANCZOS)
            photo = ImageTk.PhotoImage(img)
            self._icon_photo = photo
            self.wm_iconphoto(True, photo)
        except Exception:
            pass

        if sys.platform == "win32":
            try:
                hwnd = ctypes.windll.user32.GetParent(self.winfo_id()) or self.winfo_id()
                WM_SETICON = 0x0080
                ICON_SMALL = 0
                ICON_BIG = 1
                IMAGE_ICON = 1
                LR_LOADFROMFILE = 0x0010

                hicon_big = ctypes.windll.user32.LoadImageW(
                    None, icon_path, IMAGE_ICON, 32, 32, LR_LOADFROMFILE
                )
                hicon_small = ctypes.windll.user32.LoadImageW(
                    None, icon_path, IMAGE_ICON, 16, 16, LR_LOADFROMFILE
                )
                if hicon_big:
                    self._hicon_big = hicon_big
                    ctypes.windll.user32.SendMessageW(hwnd, WM_SETICON, ICON_BIG, hicon_big)
                if hicon_small:
                    self._hicon_small = hicon_small
                    ctypes.windll.user32.SendMessageW(hwnd, WM_SETICON, ICON_SMALL, hicon_small)
            except Exception:
                pass

    def _setup_table_style(self):
        style = ttk.Style(self)
        style.theme_use("default")
        style.configure(
            "Vault.Treeview",
            background="#1e1e22",
            foreground="#f1f1f1",
            fieldbackground="#1e1e22",
            rowheight=28,
            font=("Segoe UI", 10),
            borderwidth=0,
        )
        style.configure(
            "Vault.Treeview.Heading",
            background="#2b2d33",
            foreground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            padding=(6, 6),
        )
        style.map(
            "Vault.Treeview",
            background=[("selected", "#1f538d")],
            foreground=[("selected", "#ffffff")],
        )
        style.map(
            "Vault.Treeview.Heading",
            background=[("active", "#383b44")],
        )

    def _build_lock_ui(self):
        box = ctk.CTkFrame(self.lock_frame, width=420)
        box.place(relx=0.5, rely=0.5, anchor="center")

        self.lock_title = ctk.CTkLabel(box, text=APP_TITLE, font=ctk.CTkFont(size=24, weight="bold"))
        self.lock_title.pack(padx=30, pady=(28, 6))

        self.lock_desc = ctk.CTkLabel(box, text="", wraplength=350, text_color="gray75")
        self.lock_desc.pack(padx=30, pady=(0, 18))

        self.pw1_entry = ctk.CTkEntry(box, placeholder_text="Pääsalasana", show="*", width=320)
        self.pw1_entry.pack(padx=30, pady=(0, 10))
        self.pw1_entry.bind("<Return>", lambda _e: self._on_unlock_or_create())

        self.pw2_entry = ctk.CTkEntry(box, placeholder_text="Vahvista pääsalasana", show="*", width=320)
        self.pw2_entry.bind("<Return>", lambda _e: self._on_unlock_or_create())

        self.unlock_btn = ctk.CTkButton(box, text="Avaa holvi", width=320, command=self._on_unlock_or_create)
        self.unlock_btn.pack(padx=30, pady=(6, 12))

        self.status_lbl = ctk.CTkLabel(box, text="", text_color="#ff6b6b", wraplength=340)
        self.status_lbl.pack(padx=30, pady=(0, 22))

    def _build_vault_ui(self):
        top_bar = ctk.CTkFrame(self.vault_frame)
        top_bar.pack(fill="x", padx=16, pady=(16, 10))

        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._refresh_list())

        self.search_entry = ctk.CTkEntry(
            top_bar,
            placeholder_text="Hae palvelua, tunnusta, osoitetta tai huomioita...",
            textvariable=self.search_var,
        )
        self.search_entry.pack(side="left", fill="x", expand=True, padx=(0, 10))

        self.eye_btn = ctk.CTkButton(top_bar, text="Näytä salasanat", width=130, command=self._toggle_reveal)
        self.eye_btn.pack(side="left", padx=(0, 8))

        ctk.CTkButton(top_bar, text="Vaihda pääsalasana", width=140, fg_color="gray35", hover_color="gray25", command=self._change_master_password).pack(side="left", padx=(0, 8))

        ctk.CTkButton(top_bar, text="Lukitse", width=90, fg_color="gray35", hover_color="gray25", command=self._lock_vault).pack(side="right")

        action_bar = ctk.CTkFrame(self.vault_frame)
        action_bar.pack(fill="x", padx=16, pady=(0, 10))

        ctk.CTkButton(action_bar, text="+ Lisää", width=90, command=self._add_entry).pack(side="left", padx=(0, 6))
        ctk.CTkButton(action_bar, text="Muokkaa", width=90, command=self._edit_entry).pack(side="left", padx=(0, 6))
        ctk.CTkButton(action_bar, text="Poista", width=90, fg_color="#8b2635", hover_color="#691a26", command=self._delete_entry).pack(side="left", padx=(0, 14))

        ctk.CTkButton(action_bar, text="Kopioi tunnus", width=115, command=self._copy_username).pack(side="left", padx=(0, 6))
        ctk.CTkButton(action_bar, text="Kopioi salasana", width=125, command=self._copy_password).pack(side="left", padx=(0, 14))

        ctk.CTkButton(action_bar, text="Varmuuskopioi", width=115, fg_color="gray35", hover_color="gray25", command=self._backup_vault).pack(side="right")
        ctk.CTkButton(action_bar, text="Vie CSV", width=95, fg_color="#2b4c7e", hover_color="#1f385e", command=self._export_csv).pack(side="right", padx=(0, 8))
        ctk.CTkButton(action_bar, text="Tuo CSV", width=95, fg_color="#2b4c7e", hover_color="#1f385e", command=self._import_csv).pack(side="right", padx=(0, 8))

        table_frame = ctk.CTkFrame(self.vault_frame)
        table_frame.pack(fill="both", expand=True, padx=16, pady=(0, 10))
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        columns = ("service", "username", "password", "notes", "updated")
        self.tree = ttk.Treeview(
            table_frame,
            columns=columns,
            show="headings",
            style="Vault.Treeview",
            selectmode="extended",
        )

        headings = {
            "service": ("Palvelu", 240),
            "username": ("Käyttäjätunnus", 220),
            "password": ("Salasana", 150),
            "notes": ("URL / Huomiot", 250),
            "updated": ("Muokattu", 145),
        }

        for col, (text, width) in headings.items():
            self.tree.heading(col, text=text, anchor="w", command=lambda c=col: self._sort_by(c))
            self.tree.column(col, width=width, minwidth=90, anchor="w", stretch=True)

        self.tree.grid(row=0, column=0, sticky="nsew", padx=(8, 0), pady=(8, 0))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Double-1>", lambda _e: self._edit_entry())

        vsb = ctk.CTkScrollbar(table_frame, command=self.tree.yview)
        vsb.grid(row=0, column=1, sticky="ns", padx=(4, 8), pady=(8, 0))
        self.tree.configure(yscrollcommand=vsb.set)

        hsb = ctk.CTkScrollbar(table_frame, orientation="horizontal", command=self.tree.xview)
        hsb.grid(row=1, column=0, sticky="ew", padx=(8, 0), pady=(4, 8))
        self.tree.configure(xscrollcommand=hsb.set)

        self.footer_lbl = ctk.CTkLabel(
            self.vault_frame,
            text=f"Holvi: {VAULT_FILE} | Ctrl/Shift: monivalinta, kaksoisklikkaus muokkaa",
            anchor="w",
            text_color="gray70",
            font=("Segoe UI", 11),
        )
        self.footer_lbl.pack(fill="x", padx=18, pady=(0, 12))

    def _show_lock_screen(self, error_msg: str = ""):
        self.vault_frame.pack_forget()
        self.lock_frame.pack(fill="both", expand=True)

        self.pw1_entry.delete(0, tk.END)
        self.pw2_entry.delete(0, tk.END)
        self.status_lbl.configure(text=error_msg)

        is_new = not os.path.exists(VAULT_FILE)
        if is_new:
            self.lock_desc.configure(text="Uusi holvi luodaan tähän kansioon. Valitse vahva pääsalasana – sitä ei voi palauttaa, jos unohdat sen.")
            self.pw2_entry.pack(padx=30, pady=(0, 12))
            self.unlock_btn.configure(text="Luo holvi")
        else:
            self.lock_desc.configure(text="Syötä pääsalasana avataksesi paikallisen holvin.")
            self.pw2_entry.pack_forget()
            self.unlock_btn.configure(text="Avaa holvi")

        self.pw1_entry.focus_set()

    def _on_unlock_or_create(self):
        pw1 = self.pw1_entry.get()
        is_new = not os.path.exists(VAULT_FILE)

        if is_new:
            pw2 = self.pw2_entry.get()
            if len(pw1) < 8:
                self.status_lbl.configure(text="Käytä vähintään 8 merkin pääsalasanaa.")
                return
            if pw1 != pw2:
                self.status_lbl.configure(text="Pääsalasanat eivät täsmää.")
                return
            self.master_password = pw1
            self.entries = []
            self.salt = os.urandom(SALT_SIZE)
            if not self._save_vault():
                return
            self._open_vault_ui()
        else:
            if not pw1:
                self.status_lbl.configure(text="Syötä pääsalasana.")
                return
            try:
                with open(VAULT_FILE, "rb") as f:
                    blob = f.read()
                entries, salt = decrypt_entries(blob, pw1)
            except Exception as exc:
                self.status_lbl.configure(text=str(exc))
                return

            self.master_password = pw1
            self.entries = entries
            self.salt = salt
            self._open_vault_ui()

    def _open_vault_ui(self):
        self.lock_frame.pack_forget()
        self.vault_frame.pack(fill="both", expand=True)
        self.reveal_passwords = False
        self.eye_btn.configure(text="Näytä salasanat")
        self._mark_dirty(False)
        self.search_var.set("")
        self._refresh_list()
        self.search_entry.focus_set()

    def _lock_vault(self):
        if self.master_password and self.dirty:
            choice = messagebox.askyesnocancel(
                "Tallentamattomia muutoksia",
                "Holvissa on tallentamattomia muutoksia.\nHaluatko tallentaa ne ennen lukitsemista?",
                parent=self,
            )
            if choice is None:
                return
            if choice is True and not self._save_vault():
                return
        self.master_password = None
        self.entries = []
        self.selected_indices = []
        self._mark_dirty(False)
        self._show_lock_screen()

    def _save_vault(self) -> bool:
        if not self.master_password:
            return False
        tmp_path = VAULT_FILE + ".tmp"
        try:
            encrypted = encrypt_entries(self.entries, self.master_password, existing_salt=self.salt)
            with open(tmp_path, "wb") as f:
                f.write(encrypted)
            os.replace(tmp_path, VAULT_FILE)
        except Exception as exc:
            if os.path.exists(tmp_path):
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
            self._mark_dirty(True)
            messagebox.showerror("Tallennus epäonnistui", str(exc), parent=self)
            return False

        self._mark_dirty(False)
        return True

    def _backup_vault(self):
        if not os.path.exists(VAULT_FILE):
            messagebox.showinfo("Holvia ei löydy", "Tallennustiedostoa hakola_vault.local.dat ei ole vielä luotu.", parent=self)
            return

        default_name = f"hakola_vault_backup_{datetime.now().strftime('%Y%m%d_%H%M')}.dat"
        target_path = filedialog.asksaveasfilename(
            title="Tallenna varmuuskopio holvista",
            initialfile=default_name,
            defaultextension=".dat",
            filetypes=[("Holvivarmuuskopio (*.dat)", "*.dat"), ("Kaikki tiedostot", "*.*")],
            parent=self,
        )
        if not target_path:
            return

        try:
            shutil.copy2(VAULT_FILE, target_path)
        except Exception as exc:
            messagebox.showerror("Varmuuskopiointi epäonnistui", str(exc), parent=self)
            return

        self.footer_lbl.configure(text=f"Varmuuskopio tallennettu: {target_path}")
        messagebox.showinfo("Varmuuskopio valmis", f"Holvi varmuuskopioitiin tiedostoon:\n{target_path}", parent=self)

    def _change_master_password(self):
        if not self.master_password:
            return
        dlg = ChangePasswordDialog(self, self.master_password)
        self.wait_window(dlg)
        if dlg.new_password:
            self.master_password = dlg.new_password
            self.salt = os.urandom(SALT_SIZE)
            if not self._save_vault():
                return
            self.footer_lbl.configure(text="Pääsalasana vaihdettu ja holvi salattu uudelleen.")
            messagebox.showinfo("Salasana vaihdettu", "Pääsalasana on päivitetty ja holvi tallennettu.", parent=self)

    def _sort_by(self, col: str):
        if self.sort_col == col:
            self.sort_desc = not self.sort_desc
        else:
            self.sort_col = col
            self.sort_desc = False
        self._refresh_list()

    def _refresh_list(self):
        query = self.search_var.get().strip().lower()
        for row_id in self.tree.get_children():
            self.tree.delete(row_id)

        indexed_items = []
        for idx, item in enumerate(self.entries):
            haystack = (
                f"{item.get('service', '')} {item.get('username', '')} "
                f"{item.get('notes', '')} {item.get('updated', '')}"
            ).lower()
            if query and query not in haystack:
                continue
            indexed_items.append((idx, item))

        indexed_items.sort(
            key=lambda pair: (pair[1].get(self.sort_col, "") or "").lower(),
            reverse=self.sort_desc,
        )

        for idx, item in indexed_items:
            pw = item.get("password", "")
            pw_display = pw if self.reveal_passwords else ("*" * len(pw) if pw else "-")
            self.tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(
                    item.get("service", ""),
                    item.get("username", ""),
                    pw_display,
                    item.get("notes", ""),
                    item.get("updated", ""),
                ),
            )

        self.selected_indices = []

    def _on_select(self, _event):
        sel = self.tree.selection()
        valid: list[int] = []
        for item_id in sel:
            try:
                idx = int(item_id)
                if 0 <= idx < len(self.entries):
                    valid.append(idx)
            except ValueError:
                continue
        self.selected_indices = valid

    def _get_single_selected_entry(self) -> dict | None:
        if len(self.selected_indices) == 0:
            messagebox.showinfo("Valinta puuttuu", "Valitse ensin merkintä listalta.")
            return None
        if len(self.selected_indices) > 1:
            messagebox.showinfo("Useita valittuna", "Valitse vain yksi merkintä tätä toimintoa varten.")
            return None
        return self.entries[self.selected_indices[0]]

    def _toggle_reveal(self):
        self.reveal_passwords = not self.reveal_passwords
        self.eye_btn.configure(text="Piilota salasanat" if self.reveal_passwords else "Näytä salasanat")
        self._refresh_list()

    def _add_entry(self):
        dlg = EntryDialog(self, "Lisää merkintä")
        self.wait_window(dlg)
        if dlg.result:
            self.entries.append(dlg.result)
            self._mark_dirty(True)
            self._save_vault()
            self._refresh_list()

    def _edit_entry(self):
        entry = self._get_single_selected_entry()
        if not entry:
            return
        target_idx = self.selected_indices[0]
        dlg = EntryDialog(self, "Muokkaa merkintää", initial=entry)
        self.wait_window(dlg)
        if dlg.result:
            self.entries[target_idx] = dlg.result
            self._mark_dirty(True)
            self._save_vault()
            self._refresh_list()

    def _delete_entry(self):
        if not self.selected_indices:
            messagebox.showinfo("Valinta puuttuu", "Valitse ensin yksi tai useampi merkintä listalta.")
            return

        indices_to_delete = sorted({i for i in self.selected_indices if 0 <= i < len(self.entries)})
        if not indices_to_delete:
            return

        if len(indices_to_delete) == 1:
            target_name = self.entries[indices_to_delete[0]].get("service", "")
            prompt = f"Poistetaanko merkintä '{target_name}'?"
        else:
            sample_names = [self.entries[i].get("service", "(Nimetön)") for i in indices_to_delete[:5]]
            preview = "\n".join(f"• {name}" for name in sample_names)
            extra = f"\n...ja {len(indices_to_delete) - 5} muuta" if len(indices_to_delete) > 5 else ""
            prompt = f"Poistetaanko {len(indices_to_delete)} valittua merkintää?\n\n{preview}{extra}"

        ok = messagebox.askyesno("Vahvista poisto", prompt)
        if ok:
            for idx in sorted(indices_to_delete, reverse=True):
                del self.entries[idx]
            self._mark_dirty(True)
            self._save_vault()
            self._refresh_list()
            self.footer_lbl.configure(text=f"Poistettiin {len(indices_to_delete)} merkintää.")

    def _import_csv(self):
        file_path = filedialog.askopenfilename(
            title="Valitse selaimesta viety CSV-tiedosto",
            filetypes=[("CSV-tiedostot", "*.csv"), ("Kaikki tiedostot", "*.*")],
            parent=self,
        )
        if not file_path:
            return

        try:
            imported = parse_csv_entries(file_path)
        except Exception as exc:
            messagebox.showerror("CSV-tuonti epäonnistui", str(exc), parent=self)
            return

        if not imported:
            messagebox.showinfo("Ei tuotavia rivejä", "CSV-tiedostosta ei löytynyt kelvollisia merkintöjä.", parent=self)
            return

        self.entries.extend(imported)
        self._mark_dirty(True)
        self._save_vault()
        self._refresh_list()
        self.footer_lbl.configure(text=f"Tuotu {len(imported)} merkintää CSV-tiedostosta.")
        messagebox.showinfo(
            "Tuonti valmis",
            f"Tuotiin {len(imported)} merkintää holviin.\n\nMuista poistaa selkokielinen CSV-tiedosto levyltä tuonnin jälkeen.",
            parent=self,
        )

    def _export_csv(self):
        if not self.master_password:
            return
        if not self.entries:
            messagebox.showinfo("Ei vietäviä merkintöjä", "Holvissa ei ole merkintöjä vietäväksi.", parent=self)
            return

        warn_ok = messagebox.askyesno(
            "Varoitus: selkokielinen vienti",
            "CSV-tiedosto tallentaa merkinnät ja salasanat salaamattomina.\n"
            "Poista viety CSV-tiedosto levyltä käytön jälkeen.\n\n"
            "Jatketaanko CSV-tiedoston luontiin?",
            parent=self,
        )
        if not warn_ok:
            return

        default_name = f"hakola_vault_export_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
        file_path = filedialog.asksaveasfilename(
            title="Tallenna CSV-tiedosto",
            initialfile=default_name,
            defaultextension=".csv",
            filetypes=[("CSV-tiedostot", "*.csv"), ("Kaikki tiedostot", "*.*")],
            parent=self,
        )
        if not file_path:
            return

        try:
            exported_count = export_csv_entries(file_path, self.entries)
        except Exception as exc:
            messagebox.showerror("CSV-vienti epäonnistui", str(exc), parent=self)
            return

        self.footer_lbl.configure(text=f"Viety {exported_count} merkintää CSV-tiedostoon.")
        messagebox.showinfo(
            "Vienti valmis",
            f"Viety {exported_count} merkintää tiedostoon:\n{file_path}\n\nMuista poistaa tiedosto levyltä, kun et enää tarvitse sitä.",
            parent=self,
        )

    def _copy_to_clipboard(self, text: str, label: str):
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()
        self.footer_lbl.configure(text=f"{label} kopioitu leikepöydälle.")

    def _copy_username(self):
        entry = self._get_single_selected_entry()
        if entry:
            self._copy_to_clipboard(entry.get("username", ""), "Käyttäjätunnus")

    def _copy_password(self):
        entry = self._get_single_selected_entry()
        if entry:
            self._copy_to_clipboard(entry.get("password", ""), "Salasana")


if __name__ == "__main__":
    app = HakolaVaultApp()
    app.mainloop()