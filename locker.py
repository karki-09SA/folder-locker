import os
import sys
import time
import json
import hashlib
import threading
import tkinter as tk
from tkinter import filedialog
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import base64


PASSWORD_FILE = "password.txt"
MAX_ATTEMPTS = 3
LOCKOUT_TIME = 30
LOCK_MARKER = ".locked_meta"

BG = "#0f0f12"
CARD = "#1a1a20"
BORDER = "#2a2a35"
ACCENT = "#00e676"
ACCENT_DIM = "#00a152"
RED = "#ff4f6d"
BLUE = "#4da6ff"
PURPLE = "#a78bfa"
TEXT = "#e8e8f0"
MUTED = "#6b6b85"
INPUT_BG = "#13131a"

FONT_TITLE = ("Courier", 22, "bold")
FONT_SUB = ("Courier", 10)
FONT_LABEL = ("Courier", 10, "bold")
FONT_BODY = ("Courier", 10)
FONT_BTN = ("Courier", 11, "bold")
FONT_SMALL = ("Courier", 9)


def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def save_password(password):
    with open(PASSWORD_FILE, "w") as f:
        f.write(hash_password(password))

def check_password(input_password):
    if not os.path.exists(PASSWORD_FILE):
        return False
    with open(PASSWORD_FILE, "r") as f:
        stored = f.read().strip()
    return hash_password(input_password) == stored

def password_exists():
    return os.path.exists(PASSWORD_FILE)


def derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

def encrypt_file(filepath, fernet):
    with open(filepath, "rb") as f:
        data = f.read()
    encrypted = fernet.encrypt(data)
    with open(filepath + ".enc", "wb") as f:
        f.write(encrypted)
    os.remove(filepath)

def decrypt_file(filepath, fernet):
    with open(filepath, "rb") as f:
        data = f.read()
    decrypted = fernet.decrypt(data)
    original_path = filepath[:-4]
    with open(original_path, "wb") as f:
        f.write(decrypted)
    os.remove(filepath)


def lock_folder(folder_path, password):
    if not os.path.exists(folder_path):
        return False, "Folder not found."

    marker = os.path.join(folder_path, LOCK_MARKER)
    if os.path.exists(marker):
        return False, "Folder is already locked!"

    try:
        salt = os.urandom(16)
        key = derive_key(password, salt)
        f = Fernet(key)

        with open(marker, "w") as m:
            json.dump({"salt": base64.b64encode(salt).decode()}, m)

        file_count = 0
        for root, dirs, files in os.walk(folder_path):
            for filename in files:
                if filename == LOCK_MARKER:
                    continue
                filepath = os.path.join(root, filename)
                encrypt_file(filepath, f)
                file_count += 1

        return True, f"Locked! {file_count} file(s) encrypted."

    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, f"Error: {str(e)}"


def unlock_folder(folder_path, password):
    if not os.path.exists(folder_path):
        return False, "Folder not found."

    marker = os.path.join(folder_path, LOCK_MARKER)
    if not os.path.exists(marker):
        return False, "This folder is not locked."

    try:
        with open(marker, "r") as m:
            data = json.load(m)
        salt = base64.b64decode(data["salt"])
        key = derive_key(password, salt)
        f = Fernet(key)

        test_file = None
        for root, dirs, files in os.walk(folder_path):
            for filename in files:
                if filename.endswith(".enc"):
                    test_file = os.path.join(root, filename)
                    break
            if test_file:
                break

        if test_file:
            with open(test_file, "rb") as tf:
                test_data = tf.read()
            try:
                f.decrypt(test_data)
            except Exception:
                return False, "Wrong password!"

        file_count = 0
        for root, dirs, files in os.walk(folder_path):
            for filename in files:
                if filename == LOCK_MARKER or not filename.endswith(".enc"):
                    continue
                filepath = os.path.join(root, filename)
                decrypt_file(filepath, f)
                file_count += 1

        os.remove(marker)
        return True, f"Unlocked! {file_count} file(s) decrypted."

    except PermissionError:
        return False, "Permission denied."
    except Exception as e:
        return False, f"Error: {str(e)}"


def make_button(parent, text, command, color=ACCENT, width=18):
    btn = tk.Button(
        parent, text=text, command=command,
        bg=color, fg=BG if color == ACCENT else TEXT,
        font=FONT_BTN, relief="flat", cursor="hand2",
        activebackground=ACCENT_DIM, activeforeground=BG,
        padx=14, pady=9, width=width, bd=0
    )
    btn.bind("<Enter>", lambda e: btn.config(bg=ACCENT_DIM if color == ACCENT else "#3a3a48"))
    btn.bind("<Leave>", lambda e: btn.config(bg=color))
    return btn

def make_entry(parent, show=None):
    frame = tk.Frame(parent, bg=BORDER, padx=1, pady=1)
    entry = tk.Entry(
        frame, show=show, bg=INPUT_BG, fg=TEXT,
        font=FONT_BODY, relief="flat", bd=6,
        insertbackground=ACCENT, selectbackground=ACCENT_DIM
    )
    entry.pack(fill="x")
    return frame, entry

def make_label(parent, text, color=MUTED, font=FONT_SMALL, anchor="w"):
    return tk.Label(parent, text=text, bg=BG, fg=color, font=font, anchor=anchor)

def separator(parent):
    tk.Frame(parent, bg=BORDER, height=1).pack(fill="x", pady=16)


class FolderLockerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Folder Locker")
        self.root.configure(bg=BG)
        self.root.resizable(False, False)
        self.attempts = 0
        self.locked_out = False

        w, h = 520, 660
        x = (self.root.winfo_screenwidth() - w) // 2
        y = (self.root.winfo_screenheight() - h) // 2
        self.root.geometry(f"{w}x{h}+{x}+{y}")

        self.build_ui()
        self.show_frame("setup" if not password_exists() else "main")

    def build_ui(self):
        self.frames = {}
        for name, builder in [
            ("setup", self.build_setup),
            ("main", self.build_main),
            ("lock", self.build_lock),
            ("unlock", self.build_unlock),
            ("change", self.build_change),
        ]:
            f = tk.Frame(self.root, bg=BG)
            f.place(relwidth=1, relheight=1)
            builder(f)
            self.frames[name] = f

    def show_frame(self, name):
        self.frames[name].lift()
        if name == "lock":
            self.lock_path_entry.delete(0, "end")
            self.lock_pw_entry.delete(0, "end")
            self.lock_msg_var.set("")
        if name == "unlock":
            self.unlock_path_entry.delete(0, "end")
            self.unlock_pw_entry.delete(0, "end")
            self.unlock_msg_var.set("")
            self.attempts = 0
        if name == "change":
            for e in [self.old_pw_entry, self.new_pw_entry, self.conf_pw_entry]:
                e.delete(0, "end")
            self.change_msg_var.set("")

    def header(self, parent, subtitle=""):
        tk.Frame(parent, bg=BG, height=10).pack()
        tk.Label(parent, text="FOLDER LOCKER",
                 bg=BG, fg=ACCENT, font=FONT_TITLE).pack(pady=(20, 2))
        tk.Label(parent, text="ENCRYPTED EDITION",
                 bg=BG, fg=ACCENT_DIM, font=("Courier", 8, "bold")).pack(pady=(0, 2))
        if subtitle:
            tk.Label(parent, text=subtitle, bg=BG, fg=MUTED,
                     font=FONT_SUB).pack(pady=(0, 6))
        separator(parent)

    def status_label(self, parent, var):
        lbl = tk.Label(parent, textvariable=var, bg=BG,
                       font=FONT_SMALL, wraplength=400, justify="center")
        lbl.pack(pady=6)
        return lbl

    def path_row_widget(self, parent, entry_attr, browse_cmd):
        row = tk.Frame(parent, bg=BG)
        row.pack(fill="x", pady=(0, 12))
        border = tk.Frame(row, bg=BORDER, padx=1, pady=1)
        border.pack(side="left", fill="x", expand=True)
        entry = tk.Entry(border, bg=INPUT_BG, fg=TEXT, font=FONT_BODY,
                         relief="flat", bd=6, insertbackground=ACCENT)
        entry.pack(fill="x")
        setattr(self, entry_attr, entry)
        tk.Button(row, text="Browse", command=browse_cmd, bg=CARD, fg=TEXT,
                  font=FONT_SMALL, relief="flat", cursor="hand2",
                  padx=10, pady=6, bd=0).pack(side="left", padx=(6, 0))

    def msg(self, var, lbl, text, color=MUTED):
        var.set(text)
        lbl.config(fg=color)

    def build_setup(self, f):
        self.header(f, "FIRST TIME SETUP")
        wrap = tk.Frame(f, bg=BG)
        wrap.pack(padx=50, fill="x")
        make_label(wrap, "Create your master password.", TEXT, FONT_LABEL).pack(anchor="w", pady=(0, 16))

        for label, attr in [("CREATE PASSWORD", "setup_pw1"), ("CONFIRM PASSWORD", "setup_pw2")]:
            make_label(wrap, label).pack(anchor="w")
            tk.Frame(wrap, bg=BG, height=4).pack()
            border, entry = make_entry(wrap, show="●")
            border.pack(fill="x", pady=(0, 12))
            setattr(self, attr, entry)

        self.setup_msg = tk.StringVar()
        self.setup_lbl = self.status_label(wrap, self.setup_msg)
        make_button(wrap, "CREATE PASSWORD", self.do_setup, ACCENT, 28).pack(fill="x", pady=(8, 0))

    def do_setup(self):
        p1, p2 = self.setup_pw1.get(), self.setup_pw2.get()
        if not p1:
            return self.msg(self.setup_msg, self.setup_lbl, "Password cannot be empty.", RED)
        if len(p1) < 4:
            return self.msg(self.setup_msg, self.setup_lbl, "Min 4 characters required.", RED)
        if p1 != p2:
            return self.msg(self.setup_msg, self.setup_lbl, "Passwords don't match!", RED)
        save_password(p1)
        self.msg(self.setup_msg, self.setup_lbl, "Password saved!", ACCENT)
        self.root.after(900, lambda: self.show_frame("main"))

    def build_main(self, f):
        self.header(f, "SECURE YOUR FILES")
        wrap = tk.Frame(f, bg=BG)
        wrap.pack(padx=50, fill="x")
        make_label(wrap, "What do you want to do?", TEXT, FONT_LABEL).pack(anchor="w", pady=(0, 16))

        badge = tk.Frame(wrap, bg="#0d2218", padx=12, pady=10)
        badge.pack(fill="x", pady=(0, 20))
        tk.Label(badge, text="Files are encrypted with AES-128",
                 bg="#0d2218", fg=ACCENT, font=FONT_SMALL).pack()
        tk.Label(badge, text="Even if someone finds the folder, they cannot open the files.",
                 bg="#0d2218", fg=MUTED, font=("Courier", 8)).pack()

        for label, target, color in [
            ("LOCK & ENCRYPT FOLDER", "lock", ACCENT),
            ("UNLOCK & DECRYPT FOLDER", "unlock", BLUE),
            ("CHANGE PASSWORD", "change", PURPLE),
        ]:
            make_button(wrap, label, lambda t=target: self.show_frame(t), color, 28).pack(fill="x", pady=6)

        separator(wrap)
        make_button(wrap, "EXIT", self.root.destroy, "#2a2a35", 28).pack(fill="x")
        tk.Label(f, text="python folder locker - assignment build",
                 bg=BG, fg=BORDER, font=FONT_SMALL).pack(side="bottom", pady=10)

    def build_lock(self, f):
        self.header(f, "LOCK & ENCRYPT FOLDER")
        wrap = tk.Frame(f, bg=BG)
        wrap.pack(padx=50, fill="x")

        make_label(wrap, "SELECT FOLDER TO LOCK", TEXT, FONT_LABEL).pack(anchor="w")
        tk.Frame(wrap, bg=BG, height=4).pack()
        self.path_row_widget(wrap, "lock_path_entry", self.browse_lock)

        make_label(wrap, "ENTER YOUR PASSWORD").pack(anchor="w")
        tk.Frame(wrap, bg=BG, height=4).pack()
        border, self.lock_pw_entry = make_entry(wrap, show="●")
        border.pack(fill="x", pady=(0, 8))

        warn = tk.Frame(wrap, bg="#1a1000", padx=10, pady=8)
        warn.pack(fill="x", pady=(0, 12))
        tk.Label(warn, text="All files inside will be encrypted. Don't forget your password!",
                 bg="#1a1000", fg="#e0a000", font=("Courier", 8),
                 wraplength=380, justify="left").pack()

        self.lock_msg_var = tk.StringVar()
        self.lock_msg_lbl = self.status_label(wrap, self.lock_msg_var)
        make_button(wrap, "LOCK & ENCRYPT", self.do_lock, ACCENT, 28).pack(fill="x", pady=(4, 6))
        make_button(wrap, "BACK", lambda: self.show_frame("main"), "#2a2a35", 28).pack(fill="x")

    def browse_lock(self):
        path = filedialog.askdirectory(title="Select Folder to Lock")
        if path:
            self.lock_path_entry.delete(0, "end")
            self.lock_path_entry.insert(0, path)

    def do_lock(self):
        path = self.lock_path_entry.get().strip()
        pw = self.lock_pw_entry.get()
        if not path:
            return self.msg(self.lock_msg_var, self.lock_msg_lbl, "Please select a folder.", RED)
        if not pw:
            return self.msg(self.lock_msg_var, self.lock_msg_lbl, "Please enter your password.", RED)
        if not check_password(pw):
            return self.msg(self.lock_msg_var, self.lock_msg_lbl, "Wrong password!", RED)

        self.msg(self.lock_msg_var, self.lock_msg_lbl, "Encrypting files...", BLUE)
        self.root.update()

        def run():
            ok, msg = lock_folder(path, pw)
            color = ACCENT if ok else RED
            self.root.after(0, lambda: self.msg(
                self.lock_msg_var, self.lock_msg_lbl, msg, color))
        threading.Thread(target=run, daemon=True).start()

    def build_unlock(self, f):
        self.header(f, "UNLOCK & DECRYPT FOLDER")
        wrap = tk.Frame(f, bg=BG)
        wrap.pack(padx=50, fill="x")

        make_label(wrap, "SELECT FOLDER TO UNLOCK", TEXT, FONT_LABEL).pack(anchor="w")
        tk.Frame(wrap, bg=BG, height=4).pack()
        self.path_row_widget(wrap, "unlock_path_entry", self.browse_unlock)

        make_label(wrap, "ENTER YOUR PASSWORD").pack(anchor="w")
        tk.Frame(wrap, bg=BG, height=4).pack()
        border, self.unlock_pw_entry = make_entry(wrap, show="●")
        border.pack(fill="x", pady=(0, 12))

        self.unlock_msg_var = tk.StringVar()
        self.unlock_msg_lbl = self.status_label(wrap, self.unlock_msg_var)
        make_button(wrap, "UNLOCK & DECRYPT", self.do_unlock, BLUE, 28).pack(fill="x", pady=(4, 6))
        make_button(wrap, "BACK", lambda: self.show_frame("main"), "#2a2a35", 28).pack(fill="x")

    def browse_unlock(self):
        path = filedialog.askdirectory(title="Select Folder to Unlock")
        if path:
            self.unlock_path_entry.delete(0, "end")
            self.unlock_path_entry.insert(0, path)

    def do_unlock(self):
        if self.locked_out:
            return self.msg(self.unlock_msg_var, self.unlock_msg_lbl, "Still locked out! Wait...", RED)

        path = self.unlock_path_entry.get().strip()
        pw = self.unlock_pw_entry.get()

        if not path:
            return self.msg(self.unlock_msg_var, self.unlock_msg_lbl, "Please select a folder.", RED)
        if not pw:
            return self.msg(self.unlock_msg_var, self.unlock_msg_lbl, "Please enter your password.", RED)

        if not check_password(pw):
            self.attempts += 1
            remaining = MAX_ATTEMPTS - self.attempts
            if remaining > 0:
                self.msg(self.unlock_msg_var, self.unlock_msg_lbl,
                          f"Wrong password! {remaining} attempt(s) left.", RED)
            else:
                self.locked_out = True
                self.msg(self.unlock_msg_var, self.unlock_msg_lbl,
                          "Too many attempts! Locked out for 30s...", RED)
                threading.Thread(target=self.lockout_timer, daemon=True).start()
            self.unlock_pw_entry.delete(0, "end")
            return

        self.msg(self.unlock_msg_var, self.unlock_msg_lbl, "Decrypting files...", BLUE)
        self.root.update()

        def run():
            ok, msg = unlock_folder(path, pw)
            color = ACCENT if ok else RED
            self.root.after(0, lambda: self.msg(
                self.unlock_msg_var, self.unlock_msg_lbl, msg, color))
        threading.Thread(target=run, daemon=True).start()
        self.unlock_pw_entry.delete(0, "end")

    def lockout_timer(self):
        for i in range(LOCKOUT_TIME, 0, -1):
            self.root.after(0, lambda s=i: self.msg(
                self.unlock_msg_var, self.unlock_msg_lbl,
                f"Locked out. Try again in {s}s...", RED))
            time.sleep(1)
        self.locked_out = False
        self.attempts = 0
        self.root.after(0, lambda: self.msg(
            self.unlock_msg_var, self.unlock_msg_lbl, "You may try again.", MUTED))

    def build_change(self, f):
        self.header(f, "CHANGE PASSWORD")
        wrap = tk.Frame(f, bg=BG)
        wrap.pack(padx=50, fill="x")

        for label, attr in [
            ("CURRENT PASSWORD", "old_pw_entry"),
            ("NEW PASSWORD", "new_pw_entry"),
            ("CONFIRM NEW", "conf_pw_entry"),
        ]:
            make_label(wrap, label).pack(anchor="w")
            tk.Frame(wrap, bg=BG, height=4).pack()
            border, entry = make_entry(wrap, show="●")
            border.pack(fill="x", pady=(0, 12))
            setattr(self, attr, entry)

        self.change_msg_var = tk.StringVar()
        self.change_msg_lbl = self.status_label(wrap, self.change_msg_var)
        make_button(wrap, "CHANGE PASSWORD", self.do_change, PURPLE, 28).pack(fill="x", pady=(10, 6))
        make_button(wrap, "BACK", lambda: self.show_frame("main"), "#2a2a35", 28).pack(fill="x")

    def do_change(self):
        old, new, conf = self.old_pw_entry.get(), self.new_pw_entry.get(), self.conf_pw_entry.get()
        if not check_password(old):
            return self.msg(self.change_msg_var, self.change_msg_lbl, "Current password incorrect.", RED)
        if len(new) < 4:
            return self.msg(self.change_msg_var, self.change_msg_lbl, "New password too short (min 4).", RED)
        if new != conf:
            return self.msg(self.change_msg_var, self.change_msg_lbl, "New passwords don't match!", RED)
        save_password(new)
        self.msg(self.change_msg_var, self.change_msg_lbl, "Password changed!", ACCENT)
        for e in [self.old_pw_entry, self.new_pw_entry, self.conf_pw_entry]:
            e.delete(0, "end")


if __name__ == "__main__":
    root = tk.Tk()
    FolderLockerApp(root)
    root.mainloop()