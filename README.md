# Password Generator

A desktop password generator built with **Python** and **Tkinter** (no third-party packages).

## Features
- Cryptographically secure randomness (`secrets` module)
- Length 4–64 (slider or spin box)
- Uppercase, lowercase, digits, symbols
- Exclude look-alike characters (O, 0, l, 1, I …)
- Guarantees at least one character from each selected type
- Live strength meter (entropy in bits)
- Copy to clipboard, show/hide password
- Session history, double-click to copy, save to `.txt`

## Requirements
- Python 3.8+
- Tkinter (bundled with Python on Windows/macOS; on Debian/Ubuntu: `sudo apt install python3-tk`)

## Run
```bash
python password_generator.py
```

## Project structure
```
password_generator.py   # logic (generate_password, estimate_strength) + Tkinter GUI
README.md
```

## How it works
1. `build_pools()` creates a character pool per selected option.
2. `generate_password()` picks one character from each pool, fills the rest from the combined pool using `secrets.choice`, then shuffles with `secrets.randbelow`.
3. `estimate_strength()` computes entropy = length × log2(pool size) and maps it to Very Weak → Very Strong.

## Ideas for extension
- Passphrase mode (word lists)
- Dark theme toggle
- Auto-clear clipboard after N seconds
- Packaging to `.exe` with `pyinstaller --onefile --windowed password_generator.py`
