"""
Airgorah for Windows — GUI.

Mirrors the original (GTK) app's windows and functions:

  * Interfaces: pick the wireless interface at the top (the
    original's launch picker).
  * Main window: live AP table (sortable columns, band + channel
    filters like the original's right bar), clients table for the
    selected AP, start/stop scan, clear results, save capture.
  * Deauth: broadcast (all clients) or one selected client.
  * Decrypt: wordlist OR bruteforce (charset + length), for a
    captured handshake — or a PMKID if the capture has one.
  * Settings: MAC address change for the adapter (admin), and the
    app remembers your interface + wordlist in
    %APPDATA%\\airgorah\\config.json like the original's config file.

Buttons whose hardware requirements the machine does not meet are
disabled with the reason in the status bar.
"""

import json
import os
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import capture as capture_mod
from . import crack as crack_mod
from . import scanner

CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")),
                          "airgorah")
CONFIG_PATH = os.path.join(CONFIG_DIR, "config.json")


def load_config():
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_config(cfg):
    try:
        os.makedirs(CONFIG_DIR, exist_ok=True)
        with open(CONFIG_PATH, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception:
        pass


def band_of(channel):
    if channel is None:
        return None
    return "2.4" if channel <= 14 else "5"


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Airgorah — WiFi Security Auditing (Windows)")
        self.geometry("1020x680")
        self.configure(bg="#1e1e2e")
        self.cfg = load_config()
        self.selected_ap = None
        self.selected_client = None
        self.all_aps = []
        self._stop_capture = None
        self._netcut_session = None
        self._sort_state = {}
        self._build()
        self.refresh_caps()
        self.load_interfaces()
        self.do_scan()

    # ---------- UI construction ----------
    def _build(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background="#181825",
                        foreground="#cdd6f4", fieldbackground="#181825",
                        rowheight=22)
        style.configure("Treeview.Heading", background="#313244",
                        foreground="#cdd6f4")
        style.configure("TButton", background="#313244",
                        foreground="#cdd6f4", padding=6)
        style.configure("TLabel", background="#1e1e2e", foreground="#cdd6f4")
        style.configure("TCheckbutton", background="#1e1e2e",
                        foreground="#cdd6f4")

        # Interface picker (original: launch window)
        bar0 = tk.Frame(self, bg="#1e1e2e")
        bar0.pack(fill="x", padx=10, pady=(8, 0))
        tk.Label(bar0, text="Interface:", bg="#1e1e2e", fg="#cdd6f4",
                 font=("Segoe UI", 10, "bold")).pack(side="left")
        self.iface_var = tk.StringVar()
        self.iface_box = ttk.Combobox(bar0, textvariable=self.iface_var,
                                      width=28, state="readonly")
        self.iface_box.pack(side="left", padx=6)
        tk.Label(bar0, text="New MAC:", bg="#1e1e2e", fg="#cdd6f4").pack(
            side="left", padx=(16, 2))
        self.mac_entry = tk.Entry(bar0, width=18, bg="#181825",
                                  fg="#cdd6f4", insertbackground="#cdd6f4")
        self.mac_entry.pack(side="left")
        ttk.Button(bar0, text="Apply MAC", command=self.apply_mac).pack(
            side="left", padx=4)
        ttk.Button(bar0, text="Restore MAC", command=self.restore_mac).pack(
            side="left")

        # AP header + scan filters (original: right bar band/channel)
        top = tk.Frame(self, bg="#1e1e2e")
        top.pack(fill="x", padx=10, pady=8)
        tk.Label(top, text="Access Points", bg="#1e1e2e", fg="#cdd6f4",
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        self.band24 = tk.BooleanVar(value=True)
        self.band5 = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text="2.4 GHz", variable=self.band24,
                        command=self.apply_filter).pack(side="left", padx=4)
        ttk.Checkbutton(top, text="5 GHz", variable=self.band5,
                        command=self.apply_filter).pack(side="left")
        tk.Label(top, text="Channels:", bg="#1e1e2e", fg="#cdd6f4").pack(
            side="left", padx=(8, 2))
        self.chan_entry = tk.Entry(top, width=12, bg="#181825",
                                   fg="#cdd6f4", insertbackground="#cdd6f4")
        self.chan_entry.pack(side="left")
        self.chan_entry.bind("<Return>", lambda e: self.apply_filter())
        ttk.Button(top, text="Filter", command=self.apply_filter).pack(
            side="left", padx=4)
        ttk.Button(top, text="Clear", command=self.clear_results).pack(
            side="right")
        ttk.Button(top, text="↻ Scan", command=self.do_scan).pack(
            side="right", padx=6)
        self.btn_capture = ttk.Button(top, text="Capture (save pcap)",
                                      command=self.toggle_capture)
        self.btn_capture.pack(side="right", padx=6)
        self.btn_deauth = ttk.Button(top, text="Deauth",
                                     command=self.do_deauth)
        self.btn_deauth.pack(side="right", padx=6)
        ttk.Button(top, text="Decrypt password",
                   command=self.do_crack).pack(side="right", padx=6)

        cols = ("ssid", "bssid", "signal", "channel", "radio", "security")
        self.ap_table = ttk.Treeview(self, columns=cols, show="headings",
                                     height=11)
        for c, w in zip(cols, (220, 160, 70, 70, 110, 240)):
            self.ap_table.heading(
                c, text=c.capitalize(),
                command=lambda col=c: self.sort_by(col))
            self.ap_table.column(c, width=w)
        self.ap_table.pack(fill="both", expand=True, padx=10)
        self.ap_table.bind("<<TreeviewSelect>>", self.on_ap_select)

        mid = tk.Frame(self, bg="#1e1e2e")
        mid.pack(fill="x", padx=10, pady=8)
        tk.Label(mid, text="Clients", bg="#1e1e2e", fg="#cdd6f4",
                 font=("Segoe UI", 12, "bold")).pack(side="left")
        self.btn_netcut = ttk.Button(mid, text="Cut net (no adapter)",
                                     command=self.toggle_netcut)
        self.btn_netcut.pack(side="right", padx=6)
        ttk.Button(mid, text="Restore all",
                   command=self.netcut_restore_all).pack(side="right")
        self.lbl_cut = ttk.Label(mid, text="", style="Dim.TLabel")
        self.lbl_cut.pack(side="right", padx=8)
        ttk.Button(mid, text="From capture file…",
                   command=self.clients_from_capture).pack(side="right")
        ttk.Button(mid, text="↻ Your network (ARP)",
                   command=self.do_clients).pack(side="right", padx=6)

        ccols = ("ip", "mac", "device", "type")
        self.client_table = ttk.Treeview(self, columns=ccols,
                                         show="headings", height=5)
        for c, w in zip(ccols, (170, 200, 300, 110)):
            self.client_table.heading(c, text=c.capitalize())
            self.client_table.column(c, width=w)
        self.client_table.pack(fill="x", padx=10)
        self.client_table.bind("<<TreeviewSelect>>", self.on_client_select)

        self.log_box = tk.Text(self, height=7, bg="#11111b", fg="#a6e3a1",
                               font=("Consolas", 9), state="disabled")
        self.log_box.pack(fill="both", expand=True, padx=10, pady=8)

        self.status = tk.Label(self, text="", bg="#1e1e2e", fg="#f9e2af",
                               anchor="w", font=("Segoe UI", 9))
        self.status.pack(fill="x", padx=10, pady=(0, 8))

    # ---------- helpers ----------
    def log(self, msg):
        self.after(0, self._log_ui, msg)

    def _log_ui(self, msg):
        self.log_box.configure(state="normal")
        self.log_box.insert("end", str(msg) + "\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def refresh_caps(self):
        caps = capture_mod.capabilities()
        # NetCut runs over the normal connection — it needs only
        # Npcap (free software), never the monitor-mode adapter.
        self.btn_netcut.configure(
            state="normal" if caps["npcap"] else "disabled")
        if not caps["npcap"]:
            self.status.configure(text="Npcap not found — scanning, client "
                                  "lists and decrypting work; capture/"
                                  "deauth need Npcap + a monitor-mode adapter")
            self.btn_capture.configure(state="disabled")
            self.btn_deauth.configure(state="disabled")
        elif not caps["monitor"]:
            self.status.configure(text="Npcap found, but no monitor-mode "
                                  "wireless adapter — capture/deauth "
                                  "unavailable on this machine")
            self.btn_capture.configure(state="disabled")
            self.btn_deauth.configure(state="disabled")
        else:
            self.status.configure(text="Monitor-mode adapter detected — "
                                  "capture and deauth available "
                                  "(adapter-dependent)")

    def load_interfaces(self):
        def work():
            try:
                ifaces = scanner.list_interfaces()
            except Exception:
                ifaces = []
            names = [i["name"] for i in ifaces if i.get("name")]
            def ui():
                self.iface_box["values"] = names
                saved = self.cfg.get("interface")
                if saved in names:
                    self.iface_var.set(saved)
                elif names:
                    self.iface_var.set(names[0])
            self.after(0, ui)
        threading.Thread(target=work, daemon=True).start()

    # ---------- AP table ----------
    def do_scan(self):
        def work():
            try:
                aps = scanner.scan_networks()
            except Exception as e:
                self.log(f"[!] Scan failed: {e}")
                return
            self.all_aps = aps
            self.after(0, self.apply_filter)
            self.log(f"[*] Scan done: {len(aps)} access points")
            self.do_clients()
        threading.Thread(target=work, daemon=True).start()

    def apply_filter(self):
        chans = set()
        for part in self.chan_entry.get().replace(" ", "").split(","):
            if part.isdigit():
                chans.add(int(part))
        rows = []
        for ap in self.all_aps:
            b = band_of(ap["channel"])
            if b == "2.4" and not self.band24.get():
                continue
            if b == "5" and not self.band5.get():
                continue
            if chans and ap["channel"] not in chans:
                continue
            rows.append(ap)
        self.ap_table.delete(*self.ap_table.get_children())
        for ap in rows:
            sec = " ".join(x for x in (ap["authentication"],
                                       ap["encryption"]) if x)
            self.ap_table.insert("", "end", values=(
                ap["ssid"] or "<hidden>", ap["bssid"],
                ap["signal"] if ap["signal"] is not None else "?",
                ap["channel"] or "?", ap["radio"], sec))

    def sort_by(self, col):
        items = [(self.ap_table.set(k, col), k)
                 for k in self.ap_table.get_children("")]
        def keyfn(pair):
            v = pair[0]
            try:
                return (0, float(v), "")
            except (TypeError, ValueError):
                return (1, 0, str(v))
        reverse = self._sort_state.get(col, False)
        items.sort(key=keyfn, reverse=reverse)
        self._sort_state[col] = not reverse
        for idx, (_v, k) in enumerate(items):
            self.ap_table.move(k, "", idx)

    def clear_results(self):
        self.all_aps = []
        self.ap_table.delete(*self.ap_table.get_children())
        self.client_table.delete(*self.client_table.get_children())
        self.log("[*] Results cleared")

    def on_ap_select(self, _event):
        sel = self.ap_table.selection()
        if sel:
            self.selected_ap = self.ap_table.item(sel[0], "values")

    def on_client_select(self, _event):
        sel = self.client_table.selection()
        if sel:
            self.selected_client = self.client_table.item(sel[0], "values")

    # ---------- clients ----------
    def do_clients(self):
        self.log("[*] Finding devices on your network…")

        def work():
            try:
                clients = capture_mod.clients_via_arp()
            except Exception as e:
                self.log(f"[!] Client list failed: {e}")
                return
            # Show the list IMMEDIATELY; device names fill in one by
            # one afterwards (name lookups can take seconds each).
            self.after(0, self._fill_clients,
                       [(c["ip"], c["mac"], "identifying…", c["type"])
                        for c in clients])
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=8) as ex:
                for c, label in zip(
                        clients,
                        ex.map(lambda c: capture_mod.describe_client(
                            c["ip"], c["mac"]), clients)):
                    self.after(0, self._set_client_device,
                               c["ip"], label or "—")
        threading.Thread(target=work, daemon=True).start()

    def _set_client_device(self, ip, label):
        for item in self.client_table.get_children():
            vals = self.client_table.item(item, "values")
            if vals and vals[0] == ip:
                self.client_table.set(item, "device", label)
                return

    def clients_from_capture(self):
        if not self.selected_ap:
            messagebox.showinfo("Airgorah", "Select an access point first")
            return
        path = filedialog.askopenfilename(
            title="Monitor-mode capture", filetypes=[("pcap", "*.pcap")])
        if not path:
            return
        bssid = self.selected_ap[1]

        def work():
            try:
                macs = capture_mod.clients_from_pcap(path, bssid)
            except Exception as e:
                self.log(f"[!] Reading capture failed: {e}")
                return
            self.after(0, self._fill_clients,
                       [("", m, "station (passive)") for m in macs])
            self.log(f"[*] {len(macs)} clients seen on {bssid} in capture")
        threading.Thread(target=work, daemon=True).start()

    def _fill_clients(self, rows):
        self.client_table.delete(*self.client_table.get_children())
        for r in rows:
            self.client_table.insert("", "end", values=r)

    # ---------- capture / deauth ----------
    def toggle_capture(self):
        if self._stop_capture:
            stop, self._stop_capture = self._stop_capture, None
            self.btn_capture.configure(text="Capture (save pcap)")
            threading.Thread(target=stop, daemon=True).start()
            return
        if not self.selected_ap:
            messagebox.showinfo("Airgorah", "Select an access point first")
            return
        _ssid, bssid, _sig, channel, _radio, _sec = self.selected_ap
        path = filedialog.asksaveasfilename(
            defaultextension=".pcap", filetypes=[("pcap", "*.pcap")],
            initialfile="capture.pcap")
        if not path:
            return

        def work():
            try:
                self._stop_capture = capture_mod.start_capture(
                    bssid,
                    int(channel) if str(channel).isdigit() else 0,
                    path, log=self.log)
                self.after(0, lambda: self.btn_capture.configure(
                    text="■ Stop capture"))
            except Exception as e:
                self.log(f"[!] Capture failed: {e}")
        threading.Thread(target=work, daemon=True).start()

    def do_deauth(self):
        if not self.selected_ap:
            messagebox.showinfo("Airgorah", "Select an access point first")
            return
        _ssid, bssid, *_rest = self.selected_ap
        target = "FF:FF:FF:FF:FF:FF"
        label = "ALL clients (broadcast)"
        if self.selected_client and self.selected_client[1]:
            target = self.selected_client[1]
            label = f"client {target}"
        if not messagebox.askokcancel(
                "Airgorah",
                f"Deauth {label} of {bssid}?\n\n"
                "Only do this on a network you own."):
            return
        from .deauth import send_deauth

        def work():
            try:
                send_deauth(bssid, client_mac=target, log=self.log)
            except Exception as e:
                self.log(f"[!] {e}")
        threading.Thread(target=work, daemon=True).start()

    # ---------- netcut: the attack that needs NO extra hardware ----
    def _netcut(self):
        if self._netcut_session is None:
            from . import netcut
            self._netcut_session = netcut.NetCutSession(log=self.log)
        return self._netcut_session

    def _netcut_label(self):
        cuts = self._netcut().targets if self._netcut_session else []
        self.lbl_cut.configure(
            text=("Cutting: " + ", ".join(cuts)) if cuts else "")

    def toggle_netcut(self):
        if not self.selected_client or not self.selected_client[0]:
            messagebox.showinfo(
                "Airgorah",
                "First press 'Your network (ARP)', then select the "
                "device to cut")
            return
        target_ip = self.selected_client[0]
        session = self._netcut()

        def work():
            try:
                if target_ip in session.targets:
                    session.remove(target_ip)
                else:
                    session.add(target_ip)
            except Exception as e:
                self.log(f"[!] NetCut failed: {e}")
            self.after(0, self._netcut_label)
        if target_ip not in session.targets and not messagebox.askokcancel(
                "Airgorah",
                f"Cut {target_ip}'s internet?\n\n"
                "It stays connected to the WiFi but gets no internet. "
                "You can cut many devices — select each one and press "
                "Cut net again. 'Restore all' gives everyone back. "
                "Only on your own network."):
            return
        threading.Thread(target=work, daemon=True).start()

    def netcut_restore_all(self):
        if not self._netcut_session:
            return
        session = self._netcut_session

        def work():
            session.restore_all()
            self.after(0, self._netcut_label)
        threading.Thread(target=work, daemon=True).start()

    # ---------- decrypt (wordlist / bruteforce, handshake / PMKID) ----------
    def do_crack(self):
        if not self.selected_ap:
            messagebox.showinfo("Airgorah", "Select an access point first "
                                            "(its SSID is needed)")
            return
        ssid, bssid, *_rest = self.selected_ap
        pcap = filedialog.askopenfilename(
            title="Capture with handshake or PMKID",
            filetypes=[("pcap", "*.pcap")])
        if not pcap:
            return
        mode = messagebox.askquestion(
            "Decrypt",
            "Use a wordlist file?\n\nYes = wordlist file\n"
            "No = bruteforce (charset + length)",
            icon="question")
        check_holder = {}

        def work():
            try:
                hs = crack_mod.extract_handshake(pcap, ssid, bssid)
                if hs:
                    hs = crack_mod.pair_anonce(pcap, hs)
                if hs and hs.anonce:
                    check_holder["fn"] = hs.check
                    self.log(f"[*] Handshake loaded for {ssid} ({bssid})")
                else:
                    pm = crack_mod.extract_pmkid(pcap, ssid, bssid)
                    if not pm:
                        self.log("[!] No complete handshake or PMKID for "
                                 "that AP in the capture file")
                        return
                    check_holder["fn"] = pm.check
                    self.log(f"[*] PMKID loaded for {ssid} ({bssid})")
            except Exception as e:
                self.log(f"[!] Reading capture failed: {e}")
                return
            self.after(0, self._crack_stage2, check_holder["fn"], mode)
        threading.Thread(target=work, daemon=True).start()

    def _crack_stage2(self, check_fn, mode):
        if mode == "yes":
            words = filedialog.askopenfilename(
                title="Wordlist",
                initialfile=self.cfg.get("wordlist", ""),
                filetypes=[("text", "*.txt"), ("all", "*.*")])
            if not words:
                return
            self.cfg["wordlist"] = words
            self.cfg["interface"] = self.iface_var.get()
            save_config(self.cfg)

            def work():
                class _Target:
                    @staticmethod
                    def check(w):
                        return check_fn(w)
                crack_mod.crack(_Target(), words, log=self.log)
            threading.Thread(target=work, daemon=True).start()
        else:
            win = tk.Toplevel(self)
            win.title("Bruteforce parameters")
            win.configure(bg="#1e1e2e")
            tk.Label(win, text="Charset:", bg="#1e1e2e",
                     fg="#cdd6f4").grid(row=0, column=0, padx=8, pady=6)
            charset = ttk.Combobox(win, values=list(crack_mod.CHARSETS),
                                   state="readonly", width=16)
            charset.set("digits")
            charset.grid(row=0, column=1)
            tk.Label(win, text="Min length:", bg="#1e1e2e",
                     fg="#cdd6f4").grid(row=1, column=0, padx=8, pady=6)
            minlen = tk.Entry(win, width=6, bg="#181825", fg="#cdd6f4")
            minlen.insert(0, "8")
            minlen.grid(row=1, column=1)
            tk.Label(win, text="Max length:", bg="#1e1e2e",
                     fg="#cdd6f4").grid(row=2, column=0, padx=8, pady=6)
            maxlen = tk.Entry(win, width=6, bg="#181825", fg="#cdd6f4")
            maxlen.insert(0, "8")
            maxlen.grid(row=2, column=1)

            def start():
                cs, lo, hi = charset.get(), minlen.get(), maxlen.get()
                win.destroy()
                if not (lo.isdigit() and hi.isdigit()):
                    self.log("[!] Lengths must be numbers")
                    return

                def work2():
                    crack_mod.bruteforce(check_fn, cs, int(lo), int(hi),
                                         log=self.log)
                threading.Thread(target=work2, daemon=True).start()
            ttk.Button(win, text="Start decryption", command=start).grid(
                row=3, column=0, columnspan=2, pady=10)

    # ---------- settings: MAC change ----------
    def apply_mac(self):
        adapter = self.iface_var.get()
        mac = self.mac_entry.get().strip()
        if not adapter or not mac:
            messagebox.showinfo("Airgorah", "Pick an interface and type a "
                                            "new MAC (AA:BB:CC:DD:EE:FF)")
            return
        if not messagebox.askokcancel(
                "Airgorah",
                f"Change the MAC of '{adapter}' to {mac}?\n"
                "The adapter will restart. Needs an admin run."):
            return

        def work():
            try:
                capture_mod.set_mac_address(adapter, mac, log=self.log)
            except Exception as e:
                self.log(f"[!] {e}")
        threading.Thread(target=work, daemon=True).start()

    def restore_mac(self):
        adapter = self.iface_var.get()
        if not adapter:
            return

        def work():
            try:
                capture_mod.set_mac_address(adapter, None, log=self.log)
            except Exception as e:
                self.log(f"[!] {e}")
        threading.Thread(target=work, daemon=True).start()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
