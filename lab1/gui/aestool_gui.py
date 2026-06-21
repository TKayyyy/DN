#!/usr/bin/env python3
import secrets
import subprocess
import sys
from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox, ttk


ROOT = Path(__file__).resolve().parents[1]
MODES = ["ecb", "cbc", "ofb", "cfb", "ctr", "xts", "ccm", "gcm"]
ENCODES = ["raw", "hex", "base64"]


def default_exe():
    candidates = [
        ROOT / "build" / "Release" / "aestool.exe",
        ROOT / "build" / "aestool.exe",
        ROOT / "build" / "aestool",
    ]
    for path in candidates:
        if path.exists():
            return str(path)
    return str(candidates[0] if sys.platform.startswith("win") else candidates[-1])


def quote_cmd(cmd):
    return " ".join(f'"{item}"' if " " in item else item for item in cmd)


class PlaceholderEntry(tk.Entry):
    def __init__(self, master, placeholder, **kwargs):
        super().__init__(master, **kwargs)
        self.placeholder = placeholder
        self.placeholder_active = False
        self.normal_fg = kwargs.get("fg", "#111111")
        self.placeholder_fg = "#777777"
        self.bind("<FocusIn>", self._clear_placeholder)
        self.bind("<FocusOut>", self._show_placeholder)
        self._show_placeholder()

    def _show_placeholder(self, _event=None):
        if not self.get():
            self.placeholder_active = True
            self.configure(fg=self.placeholder_fg)
            self.insert(0, self.placeholder)

    def _clear_placeholder(self, _event=None):
        if self.placeholder_active:
            self.delete(0, tk.END)
            self.configure(fg=self.normal_fg)
            self.placeholder_active = False

    def value(self):
        return "" if self.placeholder_active else self.get().strip()

    def set_value(self, value):
        self.delete(0, tk.END)
        self.placeholder_active = False
        self.configure(fg=self.normal_fg)
        self.insert(0, value)

    def clear_value(self):
        self.delete(0, tk.END)
        self.placeholder_active = False
        self._show_placeholder()


class ToolLab1(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Tool Lab 1")
        self._blank_icon = tk.PhotoImage(width=16, height=16)
        self._blank_icon.put("#ffffff", to=(0, 0, 16, 16))
        self.iconphoto(True, self._blank_icon)
        self.geometry("980x700")
        self.minsize(900, 640)

        self.mode = tk.StringVar(value="gcm")
        self.action = tk.StringVar(value="encrypt")
        self.use_aead = tk.BooleanVar(value=True)
        self.allow_ecb = tk.BooleanVar(value=False)
        self.input_kind = tk.StringVar(value="file")
        self.encode = tk.StringVar(value="raw")
        self.kat_path = tk.StringVar(value=str(ROOT / "tests" / "vectors" / "nist_gcm.json"))
        self.mode.trace_add("write", lambda *_args: self.refresh_form())
        self.action.trace_add("write", lambda *_args: self.refresh_form())
        self.input_kind.trace_add("write", lambda *_args: self.refresh_form())

        self._build()

    def _build(self):
        pad = {"padx": 8, "pady": 5}
        root = ttk.Frame(self)
        root.pack(fill="both", expand=True, padx=10, pady=10)

        ttk.Label(root, text="Aestool").grid(row=0, column=0, sticky="w", **pad)
        self.exe_entry = self._entry(root, "Mặc định: build\\Release\\aestool.exe", row=0, column=1)
        ttk.Button(root, text="Browse", width=12, command=lambda: self.pick_file(self.exe_entry)).grid(row=0, column=2, sticky="e", **pad)
        ttk.Button(root, text="Default", width=12, command=lambda: self.exe_entry.set_value(default_exe())).grid(row=0, column=3, sticky="e", **pad)

        tabs = ttk.Notebook(root)
        tabs.grid(row=1, column=0, columnspan=4, sticky="nsew", **pad)
        self.crypto_tab = ttk.Frame(tabs)
        self.kat_tab = ttk.Frame(tabs)
        tabs.add(self.crypto_tab, text="Encrypt / Decrypt")
        tabs.add(self.kat_tab, text="KAT Tests")

        self._build_crypto_tab()
        self._build_kat_tab()

        console_bar = ttk.Frame(root)
        console_bar.grid(row=2, column=0, columnspan=4, sticky="ew", **pad)
        ttk.Label(console_bar, text="Console Output").pack(side="left")
        ttk.Button(console_bar, text="Copy cmd", width=11, command=self.copy_last_command).pack(side="right", padx=4)
        ttk.Button(console_bar, text="Clear", width=9, command=self.clear_console).pack(side="right", padx=4)

        self.log = tk.Text(root, height=11, wrap="word", bg="#1e1e1e", fg="#f2f2f2", insertbackground="#f2f2f2")
        self.log.grid(row=3, column=0, columnspan=4, sticky="nsew", **pad)

        self.last_command = []
        root.columnconfigure(1, weight=1)
        root.rowconfigure(1, weight=1)
        root.rowconfigure(3, weight=1)

    def _build_crypto_tab(self):
        pad = {"padx": 8, "pady": 5}
        tab = self.crypto_tab

        top = ttk.Frame(tab)
        top.grid(row=0, column=0, sticky="ew", **pad)
        ttk.Label(top, text="Mode").pack(side="left")
        mode_box = ttk.Combobox(top, textvariable=self.mode, values=MODES, width=10, state="readonly")
        mode_box.pack(side="left", padx=8)
        mode_box.bind("<<ComboboxSelected>>", lambda _event: self.sync_aead())
        self.aead_check = ttk.Checkbutton(top, text="AEAD (--aead)", variable=self.use_aead)
        self.aead_check.pack(side="left", padx=6)
        ttk.Radiobutton(top, text="Encrypt", variable=self.action, value="encrypt").pack(side="left", padx=6)
        ttk.Radiobutton(top, text="Decrypt", variable=self.action, value="decrypt").pack(side="left", padx=6)
        style = ttk.Style(self)
        style.configure("Run.TButton", font=("Segoe UI", 10, "bold"))
        self.run_button = self._primary_button(top, "RUN ENCRYPT", self.run_crypto, width=14)
        self.run_button.pack(side="right", padx=4)
        ttk.Button(top, text="Preview CLI", width=13, command=self.preview_command).pack(side="right", padx=4)
        ttk.Button(top, text="Help", width=8, command=self.run_help).pack(side="right", padx=4)

        key_box = ttk.LabelFrame(tab, text="Key và tham số")
        key_box.grid(row=1, column=0, sticky="ew", padx=8, pady=6)
        self.key_entry = self._file_row(key_box, 0, "Key file", "Mặc định: artifacts\\keys\\key.bin", self.pick_file)
        ttk.Button(key_box, text="Gen Key", width=11, command=self.gen_key).grid(row=0, column=5, sticky="e", padx=6, pady=5)
        ttk.Button(key_box, text="Gen XTS", width=11, command=self.gen_xts_key).grid(row=0, column=6, sticky="e", padx=6, pady=5)

        ttk.Label(key_box, text="Key hex").grid(row=1, column=0, sticky="w", padx=8, pady=5)
        self.key_hex_entry = self._entry(key_box, "Nhập key hex nếu không dùng key file", row=1, column=1, columnspan=6)

        self.iv_label = ttk.Label(key_box, text="IV/Nonce hex")
        self.iv_label.grid(row=2, column=0, sticky="w", padx=8, pady=5)
        self.iv_entry = self._entry(key_box, "Để trống để CLI tự sinh và lưu trong sidecar", row=2, column=1, columnspan=3)
        self.gen_iv_button = ttk.Button(key_box, text="IV 16B", width=11, command=lambda: self.iv_entry.set_value(secrets.token_hex(16)))
        self.gen_iv_button.grid(row=2, column=4, sticky="ew", padx=6, pady=5)
        self.gen_nonce_button = ttk.Button(key_box, text="Nonce 12B", width=11, command=lambda: self.iv_entry.set_value(secrets.token_hex(12)))
        self.gen_nonce_button.grid(row=2, column=5, sticky="ew", padx=6, pady=5)
        self.clear_iv_button = ttk.Button(key_box, text="Clear IV", width=11, command=self.iv_entry.clear_value)
        self.clear_iv_button.grid(row=2, column=6, sticky="ew", padx=6, pady=5)

        self.aad_label = ttk.Label(key_box, text="AAD text")
        self.aad_label.grid(row=3, column=0, sticky="w", padx=8, pady=5)
        self.aad_entry = self._entry(key_box, "Ví dụ: student-id=UIT, chỉ dùng cho GCM/CCM", row=3, column=1, columnspan=6)
        key_box.columnconfigure(1, weight=1)

        io_box = ttk.LabelFrame(tab, text="Input / Output")
        io_box.grid(row=2, column=0, sticky="ew", padx=8, pady=6)
        self.file_radio = ttk.Radiobutton(io_box, text="File input", variable=self.input_kind, value="file")
        self.file_radio.grid(row=0, column=0, sticky="w", padx=8, pady=5)
        self.text_radio = ttk.Radiobutton(io_box, text="Text input", variable=self.input_kind, value="text")
        self.text_radio.grid(row=0, column=1, sticky="w", padx=8, pady=5)

        self.input_entry = self._file_row(io_box, 1, "Input file", "Mặc định: artifacts\\messages\\msg.txt", self.pick_file, button_text="Browse")
        self.text_label = ttk.Label(io_box, text="Text")
        self.text_label.grid(row=2, column=0, sticky="w", padx=8, pady=5)
        self.text_entry = self._entry(io_box, "Nhập plaintext UTF-8 khi chọn Text input", row=2, column=1, columnspan=5)
        self.text_entry.row_widgets = [self.text_label, self.text_entry]
        self.output_entry = self._file_row(io_box, 3, "Output file", "Mặc định: artifacts\\cipher\\gui_gcm.bin", self.pick_save, button_text="Save as")

        ttk.Label(io_box, text="Encode").grid(row=4, column=0, sticky="w", padx=8, pady=5)
        ttk.Combobox(io_box, textvariable=self.encode, values=ENCODES, width=12, state="readonly").grid(row=4, column=1, sticky="w", padx=8, pady=5)
        ttk.Checkbutton(io_box, text="Allow ECB for large files", variable=self.allow_ecb).grid(row=4, column=2, sticky="w", padx=8, pady=5)
        ttk.Button(io_box, text="Sidecar", width=11, command=self.open_sidecar).grid(row=4, column=4, sticky="e", padx=6, pady=5)
        ttk.Button(io_box, text="Open out", width=11, command=self.open_output_folder).grid(row=4, column=5, sticky="e", padx=6, pady=5)
        io_box.columnconfigure(1, weight=1)

        tab.columnconfigure(0, weight=1)
        self.refresh_form()

    def _build_kat_tab(self):
        pad = {"padx": 8, "pady": 6}
        self._file_row(self.kat_tab, 0, "Vector JSON", "Mặc định: tests\\vectors\\nist_gcm.json", self.pick_file, button_text="Browse", var_name="kat")
        self._primary_button(self.kat_tab, "Run selected", self.run_kat, width=14).grid(row=1, column=0, sticky="w", **pad)
        self._primary_button(self.kat_tab, "Run all", self.run_all_kat, width=14).grid(row=1, column=1, sticky="w", **pad)
        self.kat_tab.columnconfigure(1, weight=1)

    def _primary_button(self, parent, text, command, width=12):
        return tk.Button(
            parent,
            text=text,
            width=width,
            command=command,
            bg="#0b74de",
            fg="white",
            activebackground="#0759aa",
            activeforeground="white",
            relief="flat",
            font=("Segoe UI", 9, "bold"),
            cursor="hand2",
        )

    def _entry(self, parent, placeholder, row, column, columnspan=1):
        entry = PlaceholderEntry(parent, placeholder)
        entry.grid(row=row, column=column, columnspan=columnspan, sticky="ew", padx=8, pady=5)
        return entry

    def _file_row(self, parent, row, label, placeholder, picker, button_text="Chọn file", var_name=None):
        label_widget = ttk.Label(parent, text=label)
        label_widget.grid(row=row, column=0, sticky="w", padx=8, pady=5)
        entry = self._entry(parent, placeholder, row=row, column=1, columnspan=3)
        button = ttk.Button(parent, text=button_text, width=11, command=lambda: picker(entry))
        button.grid(row=row, column=4, sticky="e", padx=8, pady=5)
        entry.row_widgets = [label_widget, entry, button]
        parent.columnconfigure(1, weight=1)
        if var_name == "kat":
            self.kat_entry = entry
        return entry

    def sync_aead(self):
        self.refresh_form()

    def show_widgets(self, widgets):
        for widget in widgets:
            widget.grid()

    def hide_widgets(self, widgets):
        for widget in widgets:
            widget.grid_remove()

    def refresh_form(self):
        if not hasattr(self, "iv_entry"):
            return

        mode = self.mode.get()
        action = self.action.get()
        aead_mode = mode in {"gcm", "ccm"}
        needs_iv = mode != "ecb"

        self.run_button.configure(text=f"RUN {action.upper()}")

        if aead_mode:
            self.use_aead.set(True)
            if not self.aead_check.winfo_ismapped():
                self.aead_check.pack(side="left", padx=6)
            self.show_widgets([self.aad_label, self.aad_entry])
        else:
            self.use_aead.set(False)
            self.aead_check.pack_forget()
            self.hide_widgets([self.aad_label, self.aad_entry])

        iv_widgets = [self.iv_label, self.iv_entry, self.gen_iv_button, self.gen_nonce_button, self.clear_iv_button]
        if not needs_iv:
            self.hide_widgets(iv_widgets)
        else:
            self.show_widgets([self.iv_label, self.iv_entry, self.clear_iv_button])
            if aead_mode:
                self.iv_label.configure(text="Nonce hex")
                self.iv_entry.placeholder = "Để trống để CLI tự sinh nonce 12B và lưu sidecar"
                self.gen_iv_button.grid_remove()
                self.gen_nonce_button.grid()
            else:
                self.iv_label.configure(text="IV/Tweak hex")
                self.iv_entry.placeholder = "Để trống để CLI tự sinh IV/tweak 16B"
                self.gen_iv_button.grid()
                self.gen_nonce_button.grid_remove()

        if action == "decrypt":
            if self.input_kind.get() != "file":
                self.input_kind.set("file")
            self.text_radio.grid_remove()
            self.hide_widgets(self.text_entry.row_widgets)
        else:
            self.text_radio.grid()
            if self.input_kind.get() == "text":
                self.hide_widgets(self.input_entry.row_widgets)
                self.show_widgets(self.text_entry.row_widgets)
            else:
                self.show_widgets(self.input_entry.row_widgets)
                self.hide_widgets(self.text_entry.row_widgets)

    def pick_file(self, entry):
        path = filedialog.askopenfilename(initialdir=ROOT)
        if path:
            entry.set_value(path)

    def pick_save(self, entry):
        path = filedialog.asksaveasfilename(initialdir=ROOT)
        if path:
            entry.set_value(path)

    def exe_path(self):
        return self.exe_entry.value() or default_exe()

    def key_file(self):
        return self.key_entry.value() or str(ROOT / "artifacts" / "keys" / "key.bin")

    def input_file(self):
        return self.input_entry.value() or str(ROOT / "artifacts" / "messages" / "msg.txt")

    def output_file(self):
        return self.output_entry.value() or str(ROOT / "artifacts" / "cipher" / "gui_gcm.bin")

    def kat_file(self):
        return self.kat_entry.value() or str(ROOT / "tests" / "vectors" / "nist_gcm.json")

    def key_args(self):
        key_hex = self.key_hex_entry.value()
        if key_hex:
            return ["--key-hex", key_hex]
        return ["--key", self.key_file()]

    def build_crypto_command(self):
        mode = self.mode.get()
        cmd = [self.exe_path(), self.action.get(), "--mode", mode]
        cmd.extend(self.key_args())
        iv = self.iv_entry.value()
        if iv:
            cmd.extend(["--iv", iv])
        if self.action.get() == "encrypt" and self.input_kind.get() == "text":
            text = self.text_entry.value() or "Lab 1 AES Crypto++ demo message"
            cmd.extend(["--text", text])
        else:
            cmd.extend(["--in", self.input_file()])
        cmd.extend(["--out", self.output_file()])
        if self.use_aead.get() and mode in {"gcm", "ccm"}:
            cmd.append("--aead")
        aad = self.aad_entry.value()
        if aad and mode in {"gcm", "ccm"}:
            cmd.extend(["--aad-text", aad])
        if self.encode.get() != "raw":
            cmd.extend(["--encode", self.encode.get()])
        if mode == "ecb" and self.allow_ecb.get():
            cmd.append("--allow-ecb")
        return cmd

    def run_command(self, cmd):
        self.last_command = cmd
        self.log.delete("1.0", tk.END)
        self.log.insert(tk.END, quote_cmd(cmd) + "\n\n")
        try:
            result = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=False)
            if result.stdout:
                self.log.insert(tk.END, result.stdout)
            if result.stderr:
                self.log.insert(tk.END, result.stderr)
            self.log.insert(tk.END, f"\nExit code: {result.returncode}\n")
            if result.returncode == 0:
                messagebox.showinfo("Tool Lab 1", "Command completed successfully")
            else:
                messagebox.showerror("Tool Lab 1", f"Command failed with exit code {result.returncode}")
        except Exception as exc:
            self.log.insert(tk.END, f"ERROR: {exc}\n")
            messagebox.showerror("Tool Lab 1", str(exc))

    def run_crypto(self):
        if self.action.get() == "decrypt" and self.input_kind.get() == "text":
            messagebox.showwarning("Tool Lab 1", "Decrypt cần ciphertext file. Hãy chọn File input.")
            return
        self.run_command(self.build_crypto_command())

    def preview_command(self):
        self.last_command = self.build_crypto_command()
        self.log.delete("1.0", tk.END)
        self.log.insert(tk.END, quote_cmd(self.last_command) + "\n")

    def copy_last_command(self):
        if not self.last_command:
            self.preview_command()
        self.clipboard_clear()
        self.clipboard_append(quote_cmd(self.last_command))

    def clear_console(self):
        self.log.delete("1.0", tk.END)

    def run_help(self):
        self.run_command([self.exe_path(), "--help"])

    def gen_key(self):
        self.run_command([self.exe_path(), "keygen", "--out", self.key_file()])

    def gen_xts_key(self):
        self.run_command([self.exe_path(), "keygen", "--out", self.key_file(), "--xts"])

    def run_kat(self):
        self.run_command([self.exe_path(), "--kat", self.kat_file()])

    def run_all_kat(self):
        if sys.platform.startswith("win"):
            self.run_command(["powershell", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "scripts" / "run_kat.ps1")])
        else:
            self.run_command(["bash", str(ROOT / "scripts" / "run_kat.sh")])

    def open_sidecar(self):
        sidecar = Path(self.output_file() + ".json")
        if not sidecar.exists():
            messagebox.showwarning("Tool Lab 1", "Chưa tìm thấy file sidecar .json")
            return
        if sys.platform.startswith("win"):
            subprocess.Popen(["notepad", str(sidecar)])
        else:
            subprocess.Popen(["xdg-open", str(sidecar)])

    def open_output_folder(self):
        folder = Path(self.output_file()).parent
        folder.mkdir(parents=True, exist_ok=True)
        if sys.platform.startswith("win"):
            subprocess.Popen(["explorer", str(folder)])
        else:
            subprocess.Popen(["xdg-open", str(folder)])


if __name__ == "__main__":
    ToolLab1().mainloop()
