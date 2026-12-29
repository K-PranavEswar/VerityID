"""Run locally with the isolated virtual environment using Recover-AdminMFA.ps1."""

import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox, ttk


class RecoveryWindow:
    def __init__(self, root, recovery):
        self.root = root
        self.recovery = recovery
        self.enrollment = None
        self.timer = None
        root.title("VerityID | Administrator recovery")
        root.resizable(False, False)
        root.option_add("*Font", "{Segoe UI} 10")
        self.body = ttk.Frame(root, padding=26)
        self.body.pack(fill="both", expand=True)
        self.heading("Verify the administrator account")
        self.message(
            "Enter the account details you used to create the administrator. "
            "Windows Hello will ask you to confirm ownership of this installation."
        )
        self.username = self.field("Administrator username")
        self.email = self.field("Registered administrator email")
        self.password = self.field("Current VerityID password", hidden=True)
        self.message(
            "Replacing the authenticator invalidates the old codes and signs out all administrator sessions."
        )
        self.button("Verify with Windows Hello", self.authorize)
        self.username.focus_set()
        self.timer = root.after(600000, root.destroy)

    def heading(self, text):
        ttk.Label(self.body, text=text, font=("Segoe UI", 15, "bold")).pack(anchor="w")

    def message(self, text):
        ttk.Label(self.body, text=text, wraplength=440, justify="left").pack(
            anchor="w", pady=10
        )

    def field(self, label, hidden=False):
        ttk.Label(self.body, text=label).pack(anchor="w", pady=(9, 3))
        entry = ttk.Entry(
            self.body, width=49, show="*" if hidden else "", exportselection=False
        )
        entry.pack(fill="x", ipady=4)
        return entry

    def button(self, text, callback):
        ttk.Button(self.body, text=text, command=callback).pack(
            fill="x", pady=(12, 0), ipady=4
        )

    def clear(self):
        if self.timer:
            self.root.after_cancel(self.timer)
            self.timer = None
        for widget in self.body.winfo_children():
            widget.destroy()

    def authorize(self):
        if not (
            self.username.get().strip()
            and self.email.get().strip()
            and self.password.get()
        ):
            messagebox.showwarning(
                "VerityID", "Complete all three fields.", parent=self.root
            )
            return
        password = self.password.get()
        self.password.delete(0, tk.END)
        self.root.withdraw()
        try:
            self.enrollment = self.recovery.begin(
                self.username.get(), self.email.get(), password
            )
        finally:
            password = None
            self.root.deiconify()
        self.clear()
        self.heading("Enroll a new authenticator")
        self.message(
            "1. In your authenticator, add a new account using a setup key. "
            "Choose time-based (TOTP), label it VerityID Admin and type this private key."
        )
        ttk.Label(
            self.body, text=self.enrollment.secret, font=("Consolas", 15, "bold")
        ).pack(pady=8)
        self.message(
            "2. Enter the six digits from the new entry within 10 minutes. "
            "Keep this key and the code private. Closing now cancels recovery."
        )
        self.code = self.field("New authenticator code", hidden=True)
        self.button("Confirm new authenticator and sign out all sessions", self.confirm)
        self.code.focus_set()
        self.root.lift()
        self.timer = self.root.after(600000, self.root.destroy)

    def confirm(self):
        code = self.code.get().strip()
        self.code.delete(0, tk.END)
        if not (len(code) == 6 and code.isascii() and code.isdigit()):
            messagebox.showwarning(
                "VerityID", "Enter six digits from the new entry.", parent=self.root
            )
            return
        try:
            codes = self.recovery.finish(self.enrollment, code)
        except self.recovery.VerificationError as exc:
            if exc.status_code != 401:
                raise
            messagebox.showwarning("VerityID", exc.detail, parent=self.root)
            return
        self.enrollment = None
        self.clear()
        self.heading("Save your new recovery codes")
        self.message(
            "Authenticator replaced. All previous sessions and codes have been revoked. "
            "Save these single-use codes privately. They will only be shown once."
        )
        ttk.Label(
            self.body, text="\n".join(codes), font=("Consolas", 14), justify="left"
        ).pack(pady=8)
        self.message(
            "This screen closes in 5 minutes. Wait for the next code in your authenticator, "
            "then use your existing password and that new code at the administrator portal."
        )
        self.button("I saved the codes privately. Close recovery.", self.root.destroy)
        self.timer = self.root.after(300000, self.root.destroy)
        self.root.lift()


def main():
    root = tk.Tk()
    root.withdraw()

    def report(kind, error, traceback):
        # Never expose SQL parameters, secrets, or a traceback to a window or log.
        message = (
            "Recovery could not complete. Check the installation and Windows Hello."
        )
        if isinstance(error, recovery.Denied):
            message = str(error)
        elif isinstance(error, recovery.VerificationError) and error.status_code == 429:
            message = error.detail
        messagebox.showerror("VerityID recovery", message, parent=root)
        root.destroy()

    try:
        if not sys.flags.isolated:
            raise RuntimeError()
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from scripts import admin_recovery as recovery
    except (ImportError, RuntimeError, ValueError, OSError):
        messagebox.showerror(
            "VerityID recovery",
            "Use Recover-AdminMFA.ps1 with the installed Python environment.",
        )
        root.destroy()
        return
    root.report_callback_exception = report
    try:
        recovery.require_local_owner()
        RecoveryWindow(root, recovery)
    except Exception:  # noqa: BLE001 - no exception details in an elevated window
        report(*sys.exc_info())
        return
    root.deiconify()
    root.lift()
    root.mainloop()


if __name__ == "__main__":
    main()
