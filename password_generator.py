"""
Password Generator
==================
A secure, desktop password generator built with Python and Tkinter.

Features
--------
* Cryptographically secure generation (uses the `secrets` module)
* Adjustable length (4-64) via slider or spin box
* Choose character sets: uppercase, lowercase, digits, symbols
* Option to exclude look-alike characters (O/0, l/1/I, etc.)
* Guarantees at least one character from every selected set
* Live strength meter (entropy based)
* Copy to clipboard, show/hide password
* Session history with save-to-file

Run:
    python password_generator.py
"""

import math
import secrets
import string
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

# --------------------------------------------------------------------------
# Core logic (no GUI code here, so it can be tested independently)
# --------------------------------------------------------------------------

AMBIGUOUS = set("O0oIl1|`'\"")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"

MIN_LEN, MAX_LEN = 4, 64


def build_pools(use_upper, use_lower, use_digits, use_symbols, exclude_ambiguous):
    """Return a list of character pools, one for each selected option."""
    pools = []
    if use_upper:
        pools.append(string.ascii_uppercase)
    if use_lower:
        pools.append(string.ascii_lowercase)
    if use_digits:
        pools.append(string.digits)
    if use_symbols:
        pools.append(SYMBOLS)

    if exclude_ambiguous:
        pools = ["".join(c for c in p if c not in AMBIGUOUS) for p in pools]
    return [p for p in pools if p]


def generate_password(length, use_upper=True, use_lower=True, use_digits=True,
                      use_symbols=True, exclude_ambiguous=False):
    """Generate a random password.

    Raises ValueError for invalid input (no sets selected, bad length).
    """
    pools = build_pools(use_upper, use_lower, use_digits, use_symbols,
                        exclude_ambiguous)
    if not pools:
        raise ValueError("Select at least one character type.")
    if not MIN_LEN <= length <= MAX_LEN:
        raise ValueError(f"Length must be between {MIN_LEN} and {MAX_LEN}.")
    if length < len(pools):
        raise ValueError("Length is too short for the selected character types.")

    # One guaranteed character from each pool, the rest from the combined pool
    chars = [secrets.choice(p) for p in pools]
    combined = "".join(pools)
    chars += [secrets.choice(combined) for _ in range(length - len(chars))]

    # Cryptographically secure shuffle (Fisher-Yates with secrets)
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def estimate_strength(password):
    """Return (entropy_bits, label, score 0-100) for a password."""
    if not password:
        return 0.0, "—", 0

    pool = 0
    if any(c in string.ascii_lowercase for c in password):
        pool += 26
    if any(c in string.ascii_uppercase for c in password):
        pool += 26
    if any(c in string.digits for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += len(SYMBOLS)

    entropy = len(password) * math.log2(pool) if pool else 0.0

    if entropy < 40:
        label = "Very Weak"
    elif entropy < 60:
        label = "Weak"
    elif entropy < 80:
        label = "Good"
    elif entropy < 100:
        label = "Strong"
    else:
        label = "Very Strong"

    score = min(100, int(entropy / 128 * 100))
    return entropy, label, score


# --------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------

STRENGTH_COLORS = {
    "Very Weak": "#d32f2f",
    "Weak": "#f57c00",
    "Good": "#fbc02d",
    "Strong": "#7cb342",
    "Very Strong": "#2e7d32",
    "—": "#9e9e9e",
}


class PasswordGeneratorApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Password Generator")
        self.geometry("520x620")
        self.minsize(480, 580)

        self.history = []

        # Tk variables
        self.length_var = tk.IntVar(value=16)
        self.upper_var = tk.BooleanVar(value=True)
        self.lower_var = tk.BooleanVar(value=True)
        self.digits_var = tk.BooleanVar(value=True)
        self.symbols_var = tk.BooleanVar(value=True)
        self.ambig_var = tk.BooleanVar(value=False)
        self.password_var = tk.StringVar()
        self.show_var = tk.BooleanVar(value=True)
        self.status_var = tk.StringVar(value="Ready")

        self._setup_style()
        self._build_ui()
        self.generate()

    # ---- styling ---------------------------------------------------------
    def _setup_style(self):
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Sub.TLabel", foreground="#666")
        style.configure("Accent.TButton", font=("Segoe UI", 11, "bold"),
                        padding=8)
        style.configure("Strength.Horizontal.TProgressbar", thickness=12)

    # ---- layout ----------------------------------------------------------
    def _build_ui(self):
        root = ttk.Frame(self, padding=18)
        root.pack(fill="both", expand=True)

        ttk.Label(root, text="🔐 Password Generator",
                  style="Title.TLabel").pack(anchor="w")
        ttk.Label(root, text="Create strong, random passwords instantly.",
                  style="Sub.TLabel").pack(anchor="w", pady=(0, 12))

        # Output
        out = ttk.LabelFrame(root, text="Generated password", padding=10)
        out.pack(fill="x")

        self.entry = ttk.Entry(out, textvariable=self.password_var,
                               font=("Consolas", 14), state="readonly")
        self.entry.pack(fill="x", pady=(0, 8))

        btns = ttk.Frame(out)
        btns.pack(fill="x")
        ttk.Button(btns, text="Copy", command=self.copy).pack(side="left")
        ttk.Button(btns, text="Regenerate",
                   command=self.generate).pack(side="left", padx=6)
        ttk.Checkbutton(btns, text="Show", variable=self.show_var,
                        command=self._toggle_show).pack(side="right")

        # Strength
        self.strength_label = ttk.Label(out, text="Strength: —")
        self.strength_label.pack(anchor="w", pady=(10, 2))
        self.strength_bar = ttk.Progressbar(
            out, maximum=100, style="Strength.Horizontal.TProgressbar")
        self.strength_bar.pack(fill="x")

        # Options
        opts = ttk.LabelFrame(root, text="Options", padding=10)
        opts.pack(fill="x", pady=12)

        row = ttk.Frame(opts)
        row.pack(fill="x")
        ttk.Label(row, text="Length:").pack(side="left")
        self.spin = ttk.Spinbox(row, from_=MIN_LEN, to=MAX_LEN, width=5,
                                textvariable=self.length_var,
                                command=self.generate)
        self.spin.pack(side="right")
        self.spin.bind("<Return>", lambda e: self.generate())
        self.spin.bind("<FocusOut>", lambda e: self.generate())

        self.scale = ttk.Scale(opts, from_=MIN_LEN, to=MAX_LEN,
                               orient="horizontal",
                               command=self._on_scale)
        self.scale.set(self.length_var.get())
        self.scale.pack(fill="x", pady=(6, 10))

        for text, var in [
            ("Uppercase letters (A-Z)", self.upper_var),
            ("Lowercase letters (a-z)", self.lower_var),
            ("Digits (0-9)", self.digits_var),
            ("Symbols (!@#$%…)", self.symbols_var),
            ("Exclude look-alike characters (O 0 l 1 I)", self.ambig_var),
        ]:
            ttk.Checkbutton(opts, text=text, variable=var,
                            command=self.generate).pack(anchor="w", pady=1)

        ttk.Button(root, text="Generate Password", style="Accent.TButton",
                   command=self.generate).pack(fill="x")

        # History
        hist = ttk.LabelFrame(root, text="History (this session)", padding=8)
        hist.pack(fill="both", expand=True, pady=(12, 0))

        self.listbox = tk.Listbox(hist, height=5, font=("Consolas", 10),
                                  activestyle="none")
        sb = ttk.Scrollbar(hist, orient="vertical",
                           command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=sb.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.listbox.bind("<Double-Button-1>", self._copy_from_history)

        hbtns = ttk.Frame(root)
        hbtns.pack(fill="x", pady=(6, 0))
        ttk.Button(hbtns, text="Save history…",
                   command=self.save_history).pack(side="left")
        ttk.Button(hbtns, text="Clear",
                   command=self.clear_history).pack(side="left", padx=6)
        ttk.Label(hbtns, text="Double-click an entry to copy",
                  style="Sub.TLabel").pack(side="right")

        ttk.Label(root, textvariable=self.status_var,
                  style="Sub.TLabel").pack(anchor="w", pady=(8, 0))

    # ---- actions ---------------------------------------------------------
    def _on_scale(self, value):
        self.length_var.set(int(float(value)))
        self.generate()

    def _toggle_show(self):
        self.entry.configure(show="" if self.show_var.get() else "•")

    def _current_length(self):
        try:
            n = int(self.length_var.get())
        except (tk.TclError, ValueError):
            n = 16
        n = max(MIN_LEN, min(MAX_LEN, n))
        self.length_var.set(n)
        self.scale.set(n)
        return n

    def generate(self):
        try:
            pwd = generate_password(
                self._current_length(),
                self.upper_var.get(), self.lower_var.get(),
                self.digits_var.get(), self.symbols_var.get(),
                self.ambig_var.get(),
            )
        except ValueError as exc:
            self.status_var.set(str(exc))
            self.password_var.set("")
            self._update_strength("")
            return

        self.password_var.set(pwd)
        self._update_strength(pwd)
        self._add_history(pwd)
        self.status_var.set("New password generated.")

    def _update_strength(self, pwd):
        entropy, label, score = estimate_strength(pwd)
        color = STRENGTH_COLORS[label]
        self.strength_label.configure(
            text=f"Strength: {label}  (~{entropy:.0f} bits)", foreground=color)
        self.strength_bar["value"] = score
        ttk.Style(self).configure("Strength.Horizontal.TProgressbar",
                                  background=color)

    def copy(self):
        pwd = self.password_var.get()
        if not pwd:
            self.status_var.set("Nothing to copy.")
            return
        self.clipboard_clear()
        self.clipboard_append(pwd)
        self.update()  # keep clipboard after the window closes on some systems
        self.status_var.set("Copied to clipboard.")

    # ---- history ---------------------------------------------------------
    def _add_history(self, pwd):
        if self.history and self.history[-1] == pwd:
            return
        self.history.append(pwd)
        self.listbox.insert(0, pwd)
        if len(self.history) > 50:
            self.history.pop(0)
            self.listbox.delete(tk.END)

    def _copy_from_history(self, _event):
        sel = self.listbox.curselection()
        if not sel:
            return
        self.clipboard_clear()
        self.clipboard_append(self.listbox.get(sel[0]))
        self.status_var.set("History entry copied.")

    def clear_history(self):
        self.history.clear()
        self.listbox.delete(0, tk.END)
        self.status_var.set("History cleared.")

    def save_history(self):
        if not self.history:
            messagebox.showinfo("Save history", "There is nothing to save yet.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
            title="Save password history")
        if not path:
            return
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(reversed(self.history)) + "\n")
            self.status_var.set(f"Saved to {path}")
        except OSError as exc:
            messagebox.showerror("Error", f"Could not save file:\n{exc}")


def main():
    PasswordGeneratorApp().mainloop()


if __name__ == "__main__":
    main()
