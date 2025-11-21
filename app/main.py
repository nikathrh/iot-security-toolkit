# =============================================
# app/main.py — IoT Security Evaluation Toolkit
# =============================================

import os
import datetime
import json
import tkinter as tk
from app.port_descriptions import PORT_INFO
from tkinter import ttk, messagebox, filedialog, Toplevel, Text, Scrollbar, END
from sqlalchemy import inspect
from passlib.hash import bcrypt
from PIL import Image, ImageTk

from app.db import Base, engine, SessionLocal
from app.models import User, Scan
from app.scanner import run_scan
from app.reports import generate_pdf_report

# Track login attempts per username
login_attempts = {}
MAX_ATTEMPTS = 3


# ==================================================
# AUTO DATABASE STRUCTURE CHECK
# ==================================================
try:
    inspector = inspect(engine)
    expected_tables = {"users", "scans", "devices", "findings"}
    existing_tables = set(inspector.get_table_names())

    if not expected_tables.issubset(existing_tables):
        print("⚙️  Detected missing or outdated tables — creating all...")
        Base.metadata.create_all(bind=engine)
    else:
        print("✅ Database structure verified.")
except Exception as e:
    print(f"⚠️  Database check failed: {e}")
    Base.metadata.create_all(bind=engine)


# ==================================================
# ADMIN DASHBOARD WINDOW
# ==================================================
def admin_dashboard_window(user_id, username):
    dash = tk.Tk()
    dash.title(f"IoT Security Evaluation Toolkit - Admin Panel ({username})")
    dash.state("zoomed")
    dash.configure(bg="#e9efff")

    # ---------------- HEADER ----------------
    header = tk.Frame(dash, bg="#1a237e", height=80)
    header.pack(fill="x", side="top")

    tk.Label(header, text="🛡️ Admin Dashboard - IoT Security Evaluation Toolkit",
             font=("Segoe UI", 18, "bold"), bg="#1a237e", fg="white").pack(side="left", padx=30, pady=20)
    tk.Label(header, text=f"Logged in as: {username} (Admin)",
             font=("Segoe UI", 11), bg="#1a237e", fg="#c5cae9").pack(side="right", padx=30)

    # ---------------- TABLE ----------------
    table_frame = tk.Frame(dash, bg="white")
    table_frame.pack(padx=40, pady=40, fill="both", expand=True)

    tk.Label(table_frame, text="All User Scans", font=("Segoe UI", 16, "bold"),
             bg="white", fg="#1a237e").pack(pady=(0, 15))

    columns = ("ID", "Username", "Device Name", "IP Address", "Status", "Date", "Open Ports")
    tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=18)
    for col in columns:
        tree.heading(col, text=col)
        tree.column(col, anchor="center", width=150)
    tree.pack(fill="both", expand=True)

    # ---------------- FUNCTIONS ----------------
    def refresh_admin_table():
        for item in tree.get_children():
            tree.delete(item)
        db = SessionLocal()
        scans = db.query(Scan).all()
        for s in scans:
            ports = ", ".join([str(p.get("port")) for p in s.findings.get("open_ports", [])]) if s.findings else "-"
            if "(" in s.note and ")" in s.note:
                device_part, ip_part = s.note.split("(", 1)
                device_name = device_part.strip()
                ip_addr = ip_part.replace(")", "").strip()
            else:
                device_name = s.note
                ip_addr = "-"
            user_obj = db.query(User).filter(User.id == s.user_id).first()
            username = user_obj.username if user_obj else "-"
            tree.insert("", "end", values=(s.id, username, device_name, ip_addr, s.status, s.date, ports))
        db.close()

    def export_all_reports():
        db = SessionLocal()
        scans = db.query(Scan).all()
        if not scans:
            messagebox.showwarning("No Data", "No scans available to export.")
            db.close()
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".pdf",
                                                filetypes=[("PDF files", "*.pdf")],
                                                title="Save All Reports As")
        if filepath:
            generate_pdf_report(scans, filepath)
            messagebox.showinfo("Success", f"All scan reports exported to:\n{filepath}")
        db.close()

    def delete_selected_scan():
        selected_item = tree.selection()
        if not selected_item:
            messagebox.showwarning("No Selection", "Please select a scan record to delete.")
            return
        confirm = messagebox.askyesno("Confirm Deletion", "Are you sure you want to delete this scan record?")
        if not confirm:
            return

        item = tree.item(selected_item[0])
        scan_id = item["values"][0]

        db = SessionLocal()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            db.delete(scan)
            db.commit()
            messagebox.showinfo("Deleted", f"Scan ID {scan_id} has been deleted.")
        db.close()
        refresh_admin_table()

    # ---------------- FOOTER ----------------
    footer = tk.Frame(dash, bg="#1a237e", height=70)
    footer.pack(fill="x", side="bottom")

    tk.Button(footer, text="Export All Reports", bg="#43a047", fg="white",
              font=("Segoe UI", 12, "bold"), width=18, relief="flat",
              cursor="hand2", command=export_all_reports).pack(side="left", padx=60, pady=15)
    tk.Button(footer, text="Delete Selected", bg="#f44336", fg="white",
              font=("Segoe UI", 12, "bold"), width=18, relief="flat",
              cursor="hand2", command=delete_selected_scan).pack(side="left", padx=60, pady=15)
    tk.Button(footer, text="Refresh", bg="#1976d2", fg="white",
              font=("Segoe UI", 12, "bold"), width=16, relief="flat",
              cursor="hand2", command=refresh_admin_table).pack(side="left", padx=60, pady=15)
    tk.Button(footer, text="Logout", bg="#e53935", fg="white",
              font=("Segoe UI", 12, "bold"), width=16, relief="flat",
              cursor="hand2", command=lambda: [dash.destroy(), login_window()]).pack(side="right", padx=60, pady=15)

    refresh_admin_table()
    dash.mainloop()


# ==================================================
# LOGIN WINDOW (with security upgrades)
# ==================================================
def login_window():
    import random

    def login():
        username = entry_user.get().strip()
        password = entry_pass.get().strip()

        if entry_captcha.get().strip() != str(captcha_num):
            messagebox.showerror("Error", "CAPTCHA incorrect. Please try again.")
            return

        if username in login_attempts and login_attempts[username] >= MAX_ATTEMPTS:
            messagebox.showerror("Account Locked", "Too many failed attempts. Please try again later.")
            return

        db = SessionLocal()
        user = db.query(User).filter(User.username == username).first()

        if user and bcrypt.verify(password, user.password):
            login_attempts[username] = 0
            messagebox.showinfo("Login Successful", f"Welcome, {username}!")
            root.destroy()
            if user.role == "admin":
                admin_dashboard_window(user.id, username)
            else:
                dashboard_window(user.id, username)
        else:
            login_attempts[username] = login_attempts.get(username, 0) + 1
            remaining = max(0, MAX_ATTEMPTS - login_attempts[username])
            messagebox.showerror("Error", f"Invalid credentials. {remaining} attempts left.")
        db.close()

    def toggle_password():
        if entry_pass.cget("show") == "":
            entry_pass.config(show="*")
            eye_btn.config(image=eye_closed_icon)
        else:
            entry_pass.config(show="")
            eye_btn.config(image=eye_open_icon)

    def open_register():
        root.destroy()
        register_window()

    # ---------- UI (refreshed aesthetic) ----------
    root = tk.Tk()
    root.title("IoT Security Evaluation Toolkit - Login")
    root.state("zoomed")
    root.configure(bg="#f8f9fb")

    # Card
    frame = tk.Frame(root, bg="white")
    frame.place(relx=0.5, rely=0.5, anchor="center", width=520, height=620)

    # Soft shadow effect (optional)
    shadow = tk.Frame(root, bg="#e1e5ee")
    shadow.place(relx=0.5, rely=0.5, anchor="center", width=530, height=630)
    frame.lift()

    # Logo
    try:
        logo_img = Image.open("app/static/logo.png").resize((200, 80), Image.Resampling.LANCZOS)
        logo = ImageTk.PhotoImage(logo_img)
        tk.Label(frame, image=logo, bg="white").pack(pady=(28, 10))
        frame.logo = logo
    except Exception:
        tk.Label(frame, text="[Logo Missing]", bg="white", fg="red").pack(pady=(30, 10))

    tk.Label(frame, text="Login to Your Account",
             font=("Segoe UI", 20, "bold"), bg="white", fg="#2b3a67").pack(pady=(0, 18))

    # Username
    form = tk.Frame(frame, bg="white")
    form.pack(pady=(0, 10), padx=50, fill="x")

    def make_entry(parent):
        e = tk.Entry(parent, font=("Segoe UI", 12), bd=1, relief="solid")
        e.configure(background="#f2f3f5")
        e.configure(highlightthickness=0, insertbackground="#333")
        return e

    tk.Label(form, text="Username", font=("Segoe UI", 11), bg="white", fg="#333").pack(anchor="w", pady=(0, 4))
    entry_user = make_entry(form)
    entry_user.pack(fill="x", ipady=6)

    # Password + eye
    tk.Label(form, text="Password", font=("Segoe UI", 11), bg="white", fg="#333").pack(anchor="w", pady=(12, 4))
    pass_row = tk.Frame(form, bg="white")
    pass_row.pack(fill="x")

    entry_pass = make_entry(pass_row)
    entry_pass.config(show="*")
    entry_pass.pack(side="left", fill="x", expand=True, ipady=6)

    try:
        eye_open = Image.open("app/static/eye_open.png").resize((22, 22))
        eye_closed = Image.open("app/static/eye_closed.png").resize((22, 22))
        eye_open_icon = ImageTk.PhotoImage(eye_open)
        eye_closed_icon = ImageTk.PhotoImage(eye_closed)
    except Exception:
        eye_open_icon = eye_closed_icon = None

    eye_btn = tk.Button(pass_row, image=eye_closed_icon, command=toggle_password,
                        bg="white", relief="flat", cursor="hand2", bd=0)
    eye_btn.pack(side="left", padx=(8, 0))

    # CAPTCHA
    captcha_num = random.randint(1000, 9999)
    cap = tk.Frame(frame, bg="white")
    cap.pack(pady=(14, 0))
    tk.Label(cap, text=f"Enter CAPTCHA: {captcha_num}",
             font=("Segoe UI", 11), bg="white", fg="#2b3a67").grid(row=0, column=0, padx=(0, 10))
    entry_captcha = tk.Entry(cap, font=("Segoe UI", 12), width=12, bd=1, relief="solid", background="#f2f3f5")
    entry_captcha.grid(row=0, column=1)

    # Buttons
    btns = tk.Frame(frame, bg="white")
    btns.pack(pady=(22, 6))

    tk.Button(btns, text="Login", command=login,
              bg="#4b6fff", fg="white", font=("Segoe UI", 12, "bold"),
              width=20, relief="flat", cursor="hand2").grid(row=0, column=0, padx=6)

    tk.Button(btns, text="Register", command=open_register,
              bg="#43a047", fg="white", font=("Segoe UI", 12, "bold"),
              width=20, relief="flat", cursor="hand2").grid(row=0, column=1, padx=6)

    tk.Button(frame, text="Forgot Password?",
              command=lambda: [root.destroy(), forgot_password_window()],
              bg="#f57c00", fg="white", font=("Segoe UI", 11, "bold"),
              width=20, relief="flat", cursor="hand2").pack(pady=(8, 0))

    root.mainloop()

def forgot_password_window():
    import random, re
    reset_codes = {}
    from app.email_sender import send_reset_code

    # ---------------------- SEND VERIFICATION ----------------------
    def send_code_to_email():
        username = entry_user.get().strip()
        email_input = entry_email.get().strip()

        if not username or not email_input:
            messagebox.showerror("Error", "Please enter both username and Gmail address.")
            return

        db = SessionLocal()
        user = db.query(User).filter(User.username == username).first()

        if not user:
            messagebox.showerror("Error", "Username not found!")
            db.close()
            return

        if user.email.lower() != email_input.lower():
            messagebox.showerror("Error", "Email does not match the registered Gmail for this username.")
            db.close()
            return

        code = send_reset_code(user.email)
        if not code:
            messagebox.showerror("Error", "Failed to send verification email. Please try again.")
            db.close()
            return

        reset_codes[username] = code
        messagebox.showinfo("Email Sent", f"A verification code has been sent to {user.email}.")
        db.close()

    # ---------------------- RESET PASSWORD ----------------------
    def reset_password():
        username = entry_user.get().strip()
        email_input = entry_email.get().strip()
        new_pass = entry_new_pass.get().strip()
        code_entered = entry_code.get().strip()

        if not username or not email_input or not new_pass or not code_entered:
            messagebox.showerror("Error", "Please complete all fields before resetting.")
            return

        if username not in reset_codes:
            messagebox.showerror("Error", "You must request a verification code first.")
            return
        if reset_codes[username] != code_entered:
            messagebox.showerror("Error", "Invalid verification code.")
            return

        # Password strength validation
        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
        if not re.match(pattern, new_pass):
            messagebox.showerror("Weak Password",
                "Your password must contain:\n"
                "• At least 8 characters\n"
                "• Uppercase and lowercase letters\n"
                "• A number\n"
                "• A special character (@, $, !, %, *, ?, &)")
            return

        db = SessionLocal()
        user = db.query(User).filter(User.username == username).first()
        if user and user.email.lower() == email_input.lower():
            user.password = bcrypt.hash(new_pass)
            db.commit()
            db.close()

            # ✅ Animated success popup
            success = tk.Toplevel(reset)
            success.title("Password Reset Successful")
            success.configure(bg="white")
            success.geometry("400x200+500+300")
            tk.Label(success, text="✅ Password Reset Successful!", 
                     font=("Segoe UI", 14, "bold"), bg="white", fg="#43a047").pack(pady=(40,10))
            tk.Label(success, text="Redirecting to login...", bg="white", fg="#444", font=("Segoe UI", 11)).pack()
            
            def redirect_to_login():
                success.destroy()
                reset.destroy()
                login_window()
            success.after(2000, redirect_to_login)
            return
        else:
            messagebox.showerror("Error", "Invalid username or Gmail.")
        db.close()

    # ---------------------- WINDOW DESIGN ----------------------
    reset = tk.Tk()
    reset.title("Reset Password - IoT Security Toolkit")
    reset.state("zoomed")
    reset.configure(bg="#e9efff")

    frame = tk.Frame(reset, bg="white", bd=3, relief="flat")
    frame.place(relx=0.5, rely=0.5, anchor="center", width=520, height=600)

    tk.Label(frame, text="Forgot Password", font=("Segoe UI", 18, "bold"),
             bg="white", fg="#1a237e").pack(pady=(25, 20))

    # Username
    tk.Label(frame, text="Username:", bg="white", font=("Segoe UI", 12)).pack(anchor="w", padx=60)
    entry_user = tk.Entry(frame, width=35, font=("Segoe UI", 12), bd=1, relief="solid")
    entry_user.pack(pady=(0, 10))

    # Gmail Field
    tk.Label(frame, text="Registered Gmail:", bg="white", font=("Segoe UI", 12)).pack(anchor="w", padx=60)
    entry_email = tk.Entry(frame, width=35, font=("Segoe UI", 12), bd=1, relief="solid")
    entry_email.pack(pady=(0, 10))

    # Send Code Button
    tk.Button(frame, text="Send Verification Code", bg="#1976d2", fg="white",
              font=("Segoe UI", 11, "bold"), width=25, relief="flat", cursor="hand2",
              command=send_code_to_email).pack(pady=(10, 15))

    # Verification Code
    tk.Label(frame, text="Verification Code:", bg="white", font=("Segoe UI", 12)).pack(anchor="w", padx=60)
    entry_code = tk.Entry(frame, width=35, font=("Segoe UI", 12), bd=1, relief="solid")
    entry_code.pack(pady=(0, 10))

    # ===============================
    # New Password (With Eye + Tooltip)
    # ===============================
    def show_tooltip(event):
        global tooltip
        tooltip = Toplevel(reset)
        tooltip.overrideredirect(True)
        tooltip.configure(bg="white", padx=8, pady=6, highlightthickness=1, highlightbackground="#4b6fff")
        x, y = event.x_root + 10, event.y_root + 10
        tooltip.geometry(f"+{x}+{y}")
        msg = (
            "Password must contain:\n"
            "• At least 8 characters\n"
            "• Uppercase & lowercase letters\n"
            "• At least one number\n"
            "• At least one special symbol (@, $, !, %, *, ?, &)"
        )
        tk.Label(tooltip, text=msg, bg="white", justify="left",
                 fg="#333", font=("Segoe UI", 9)).pack()

    def hide_tooltip(event):
        global tooltip
        if 'tooltip' in globals() and tooltip:
            tooltip.destroy()
            tooltip = None

    def validate_password_strength(event=None):
        pwd = entry_new_pass.get()
        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
        if re.match(pattern, pwd):
            lbl_strength.config(text="Strong password ✅", fg="#43a047")
        else:
            lbl_strength.config(text="Weak password ⚠️", fg="#e53935")

    pw_label_frame = tk.Frame(frame, bg="white")
    pw_label_frame.pack(anchor="w", padx=60)
    tk.Label(pw_label_frame, text="New Password", bg="white", font=("Segoe UI", 12)).pack(side="left")

    info_icon = tk.Label(pw_label_frame, text="ℹ️", bg="white", fg="#4b6fff", font=("Segoe UI", 12))
    info_icon.pack(side="left", padx=(6, 0))
    info_icon.bind("<Enter>", show_tooltip)
    info_icon.bind("<Leave>", hide_tooltip)

    pass_frame = tk.Frame(frame, bg="white")
    pass_frame.pack(pady=(5, 3), padx=60, fill="x")

    entry_new_pass = tk.Entry(pass_frame, show="*", width=30, font=("Segoe UI", 12),
                              bd=1, relief="solid", bg="#f2f3f5")
    entry_new_pass.grid(row=0, column=0, padx=(0, 5), sticky="ew")
    entry_new_pass.bind("<KeyRelease>", validate_password_strength)
    pass_frame.columnconfigure(0, weight=1)

    try:
        eye_open = Image.open("app/static/eye_open.png").resize((22, 22))
        eye_closed = Image.open("app/static/eye_closed.png").resize((22, 22))
        eye_open_icon = ImageTk.PhotoImage(eye_open)
        eye_closed_icon = ImageTk.PhotoImage(eye_closed)
    except Exception:
        eye_open_icon = eye_closed_icon = None

    def toggle_password():
        if entry_new_pass.cget("show") == "":
            entry_new_pass.config(show="*")
            eye_btn.config(image=eye_closed_icon)
        else:
            entry_new_pass.config(show="")
            eye_btn.config(image=eye_open_icon)

    eye_btn = tk.Button(pass_frame, image=eye_closed_icon, command=toggle_password,
                        bg="white", relief="flat", cursor="hand2", bd=0)
    eye_btn.grid(row=0, column=1)

    lbl_strength = tk.Label(frame, text="", bg="white", fg="#e53935", font=("Segoe UI", 10))
    lbl_strength.pack(pady=(3, 10))

    # Reset + Back buttons
    tk.Button(frame, text="Reset Password", bg="#43a047", fg="white",
              font=("Segoe UI", 12, "bold"), width=20, relief="flat", cursor="hand2",
              command=reset_password).pack(pady=(15, 10))

    tk.Button(frame, text="Back to Login", bg="#e53935", fg="white",
              font=("Segoe UI", 12, "bold"), width=20, relief="flat", cursor="hand2",
              command=lambda: [reset.destroy(), login_window()]).pack(pady=(5, 10))

    reset.mainloop()


# ==================================================
# REGISTER WINDOW
# ==================================================
import re
import tkinter as tk
from tkinter import messagebox, Toplevel
from PIL import Image, ImageTk
from app.db import SessionLocal
from app.models import User
from passlib.hash import bcrypt


def register_window():
    def show_tooltip(event):
        """Display tooltip near cursor"""
        global tooltip
        tooltip = Toplevel(reg)
        tooltip.overrideredirect(True)
        tooltip.configure(bg="white", padx=8, pady=6, highlightthickness=1, highlightbackground="#4b6fff")
        x, y = event.x_root + 10, event.y_root + 10
        tooltip.geometry(f"+{x}+{y}")
        msg = (
            "Password must contain:\n"
            "• At least 8 characters\n"
            "• Uppercase & lowercase letters\n"
            "• At least one number\n"
            "• At least one special symbol (@, $, !, %, *, ?, &)"
        )
        tk.Label(tooltip, text=msg, bg="white", justify="left",
                 fg="#333", font=("Segoe UI", 9)).pack()

    def hide_tooltip(event):
        """Destroy tooltip on leave"""
        global tooltip
        if 'tooltip' in globals() and tooltip:
            tooltip.destroy()
            tooltip = None

    def validate_password_strength(event=None):
        pwd = entry_pass.get()
        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
        if re.match(pattern, pwd):
            lbl_strength.config(text="Strong password ✅", fg="#43a047")
        else:
            lbl_strength.config(text="Weak password ⚠️", fg="#e53935")

    def register():
        username = entry_user.get().strip()
        password = entry_pass.get().strip()

        if not username or not password:
            messagebox.showerror("Error", "Please fill in all required fields.")
            return

        pattern = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]{8,}$"
        if not re.match(pattern, password):
            messagebox.showerror("Weak Password",
                "Your password must contain:\n"
                "• At least 8 characters\n"
                "• Uppercase and lowercase letters\n"
                "• A number\n"
                "• A special character (@, $, !, %, *, ?, &)")
            return

        db = SessionLocal()
        try:
            existing_user = db.query(User).filter(User.username == username).first()
            if existing_user:
                messagebox.showerror("Error", "Username already exists!")
                return

            total_users = db.query(User).count()
            role = "admin" if total_users == 0 else "user"
            hashed_pw = bcrypt.hash(password)
            email = entry_email.get().strip()
            new_user = User(username=username, password=hashed_pw, email=email, role=role)
            db.add(new_user)
            db.commit()
            messagebox.showinfo("Success", f"Account created successfully!\nAssigned role: {role.upper()}")
            reg.destroy()
            from app.main import login_window
            login_window()
        finally:
            db.close()

    def toggle_password():
        if entry_pass.cget("show") == "":
            entry_pass.config(show="*")
            eye_btn.config(image=eye_closed_icon)
        else:
            entry_pass.config(show="")
            eye_btn.config(image=eye_open_icon)

    # ---------- UI ----------
    reg = tk.Tk()
    reg.title("IoT Security Evaluation Toolkit - Register")
    reg.state("zoomed")
    reg.configure(bg="#f8f9fb")

    frame = tk.Frame(reg, bg="white")
    frame.place(relx=0.5, rely=0.5, anchor="center", width=540, height=620)

    # Logo
    try:
        logo_img = Image.open("app/static/logo.png").resize((200, 80), Image.Resampling.LANCZOS)
        logo = ImageTk.PhotoImage(logo_img)
        tk.Label(frame, image=logo, bg="white").pack(pady=(25, 10))
        frame.logo = logo
    except Exception:
        tk.Label(frame, text="[Logo Missing]", bg="white", fg="red").pack(pady=(30, 10))

    tk.Label(frame, text="Create an Account",
             font=("Segoe UI", 20, "bold"), bg="white", fg="#2b3a67").pack(pady=(0, 18))

    # Username
    tk.Label(frame, text="Username", font=("Segoe UI", 11), bg="white", fg="#333").pack(anchor="w", padx=70)
    entry_user = tk.Entry(frame, font=("Segoe UI", 12), bd=1, relief="solid", bg="#f2f3f5", width=30)
    entry_user.configure(highlightbackground="#d3d3d3", highlightthickness=1)
    entry_user.pack(pady=(0, 10), ipadx=8, ipady=6)

    # Password + Tooltip icon + Eye
    pw_label_frame = tk.Frame(frame, bg="white")
    pw_label_frame.pack(anchor="w", padx=70)
    tk.Label(pw_label_frame, text="Password", font=("Segoe UI", 11), bg="white", fg="#333").pack(side="left")

    info_icon = tk.Label(pw_label_frame, text="ℹ️", bg="white", fg="#4b6fff", font=("Segoe UI", 12))
    info_icon.pack(side="left", padx=(6, 0))
    info_icon.bind("<Enter>", show_tooltip)
    info_icon.bind("<Leave>", hide_tooltip)

    pass_frame = tk.Frame(frame, bg="white")
    pass_frame.pack(pady=(0, 3))

    entry_pass = tk.Entry(pass_frame, show="*", font=("Segoe UI", 12), bd=1, relief="solid", bg="#f2f3f5", width=30)
    entry_user.configure(highlightbackground="#d3d3d3", highlightthickness=1)
    entry_pass.grid(row=0, column=0, padx=(0, 5))
    entry_pass.bind("<KeyRelease>", validate_password_strength)

    try:
        eye_open = Image.open("app/static/eye_open.png").resize((22, 22))
        eye_closed = Image.open("app/static/eye_closed.png").resize((22, 22))
        eye_open_icon = ImageTk.PhotoImage(eye_open)
        eye_closed_icon = ImageTk.PhotoImage(eye_closed)
    except Exception:
        eye_open_icon = eye_closed_icon = None

    eye_btn = tk.Button(pass_frame, image=eye_closed_icon, command=toggle_password,
                        bg="white", relief="flat", cursor="hand2", bd=0)
    eye_btn.grid(row=0, column=1)

    lbl_strength = tk.Label(frame, text="", bg="white", fg="#e53935", font=("Segoe UI", 10))
    lbl_strength.pack(pady=(3, 10))

    # Buttons
    tk.Button(frame, text="Create Account", command=register,
              bg="#4b6fff", fg="white", font=("Segoe UI", 12, "bold"),
              width=22, relief="flat", cursor="hand2").pack(pady=(20, 8))

    tk.Button(frame, text="Back to Login",
              command=lambda: [reg.destroy(), __import__('app.main', fromlist=['login_window']).login_window()],
              bg="#43a047", fg="white", font=("Segoe UI", 12, "bold"),
              width=22, relief="flat", cursor="hand2").pack()
    
    # Email Field
    tk.Label(frame, text="Email (Gmail):", font=("Segoe UI", 13), bg="white").pack(anchor="w", padx=70)
    entry_email = tk.Entry(frame, width=35, font=("Segoe UI", 12))
    entry_email.pack(pady=10)



    reg.mainloop()

# ==================================================
# DASHBOARD WINDOW (USER) — FINAL FIXED VERSION
# ==================================================
def dashboard_window(user_id, username):
    import threading
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib.figure import Figure
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg

    dash = tk.Tk()
    dash.title(f"IoT Security Evaluation Toolkit - {username}")
    dash.geometry("1280x720")
    dash.configure(bg="#e9efff")

    # ---------------- HEADER ----------------
    header = tk.Frame(dash, bg="#1a237e", height=70)
    header.pack(fill="x", side="top")

    tk.Label(header, text="🛡️ IoT Security Evaluation Toolkit",
             font=("Segoe UI", 18, "bold"), bg="#1a237e", fg="white").pack(side="left", padx=30, pady=15)
    tk.Label(header, text=f"Logged in as: {username}",
             font=("Segoe UI", 11), bg="#1a237e", fg="#c5cae9").pack(side="right", padx=30)

    # ---------------- BODY ----------------
    body = tk.Frame(dash, bg="white")
    body.pack(fill="both", expand=True, padx=40, pady=(10, 0))

    tk.Label(body, text="Device Scanning Dashboard",
             font=("Segoe UI", 15, "bold"), bg="white", fg="#1a237e").pack(pady=(5, 5))
    tk.Frame(body, bg="#1a237e", height=2).pack(fill="x", padx=120, pady=(0, 10))

    # Chart + Risk Level
    chart_frame = tk.Frame(body, bg="white")
    chart_frame.pack(pady=(0, 5))
    chart_fig = Figure(figsize=(2.8, 2.8), dpi=100)
    chart_ax = chart_fig.add_subplot(111)
    chart_ax.pie([1], labels=["No Data"], colors=["#ccc"])
    chart_canvas = FigureCanvasTkAgg(chart_fig, master=chart_frame)
    chart_canvas.get_tk_widget().grid(row=0, column=0, padx=50)
    risk_label = tk.Label(chart_frame, text="Risk Level: Unknown",
                          font=("Segoe UI", 12, "bold"), bg="white", fg="#444")
    risk_label.grid(row=0, column=1, padx=50, sticky="w")

    # Input Section
    input_frame = tk.Frame(body, bg="white")
    input_frame.pack(pady=(5, 5))
    tk.Label(input_frame, text="Device Name:", bg="white", font=("Segoe UI", 11)).grid(row=0, column=0, padx=5)
    entry_name = tk.Entry(input_frame, width=25, font=("Segoe UI", 11))
    entry_name.grid(row=0, column=1, padx=10)
    tk.Label(input_frame, text="Target IP Address:", bg="white", font=("Segoe UI", 11)).grid(row=0, column=2, padx=5)
    entry_ip = tk.Entry(input_frame, width=25, font=("Segoe UI", 11))
    entry_ip.grid(row=0, column=3, padx=10)

    tk.Button(input_frame, text="Run Scan", bg="#1a73e8", fg="white",
              font=("Segoe UI", 11, "bold"), relief="flat", width=12, cursor="hand2",
              command=lambda: threading.Thread(
                  target=start_scan,
                  args=(user_id, entry_ip, tree, progress, progress_label,
                        chart_ax, chart_canvas, risk_label, entry_name)
              ).start()).grid(row=0, column=4, padx=10)

    progress = ttk.Progressbar(body, orient="horizontal", length=350, mode="determinate")
    progress.pack(pady=(3, 3))
    progress_label = tk.Label(body, text="", bg="white", fg="#333", font=("Segoe UI", 10, "italic"))
    progress_label.pack(pady=(0, 5))

    tk.Label(body, text="Scan Results", font=("Segoe UI", 12, "bold"),
             bg="white", fg="#1a237e").pack(pady=(2, 3))
    table_frame = tk.Frame(body, bg="white")
    table_frame.pack(fill="both", expand=False, pady=(0, 5))
    columns = ("ID", "Device Name", "Target", "Status", "Date", "Open Ports")
    tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=5)
    for col in columns:
        tree.heading(col, text=col)
        tree.column(col, anchor="center", width=180)
    tree.pack(fill="x", padx=30, pady=(0, 5))

    separator = tk.Frame(dash, bg="#c5cae9", height=1)
    separator.pack(fill="x", side="bottom")

    footer = tk.Frame(dash, bg="#1a237e", height=70)
    footer.pack(fill="x", side="bottom")
    footer.pack_propagate(False)

    btn_style = {
        "font": ("Segoe UI", 11, "bold"),
        "fg": "white",
        "relief": "flat",
        "height": 2,
        "width": 18,
        "cursor": "hand2"
    }

    def safe_refresh():
        try:
            refresh_table(tree, user_id)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to refresh table:\n{e}")

    def safe_export():
        try:
            export_report(user_id)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export report:\n{e}")

    export_btn = tk.Button(footer, text="Export Report", bg="#2e7d32",
                           **btn_style, command=safe_export)
    export_btn.pack(side="left", padx=70, pady=10)

    refresh_btn = tk.Button(footer, text="Refresh", bg="#1565c0",
                            **btn_style, command=safe_refresh)
    refresh_btn.pack(side="left", padx=70, pady=10)

    detail_btn = tk.Button(footer, text="View Details", bg="#6a1b9a",
                           **btn_style, command=lambda: open_scan_details(tree))
    detail_btn.pack(side="left", padx=70, pady=10)

    logout_btn = tk.Button(footer, text="Logout", bg="#c62828",
                           **btn_style, command=lambda: [dash.destroy(), login_window()])
    logout_btn.pack(side="right", padx=70, pady=10)

    refresh_table(tree, user_id)
    dash.update_idletasks()
    dash.minsize(dash.winfo_width(), dash.winfo_height())
    dash.mainloop()


# ==================================================
# SCAN FUNCTION + REFRESH + EXPORT + DETAIL VIEW
# ==================================================
def start_scan(user_id, entry_ip, tree, progress=None, progress_label=None,
               chart_ax=None, chart_canvas=None, risk_label=None, entry_name=None):
    ip = entry_ip.get().strip()
    device_name = entry_name.get().strip() or "Unknown Device"

    if not ip:
        messagebox.showwarning("Input Required", "Please enter an IP address to scan.")
        return

    try:
        import time
        progress["value"] = 0
        progress_label.config(text=f"Scanning {ip}...")

        for i in range(5):
            progress["value"] = (i + 1) * 20
            progress.update_idletasks()
            time.sleep(0.3)

        result = run_scan(ip)
        open_ports = result.get("open_ports", [])

       # =========================================
       # ENRICH PORT DATA WITH DESCRIPTION + RECOMMENDATION
       # =========================================
        enriched_ports = []

        for p in open_ports:
            port_num = p.get("port")

            # get info from PORT_INFO dictionary
            info = PORT_INFO.get(port_num, {})

            enriched_ports.append({
                "port": port_num,
                "service": p.get("service", ""),
                "banner": p.get("banner", "N/A"),
                "description": info.get("description", "No description available."),
                "recommendation": info.get("recommendation", "No recommendation."),
            })

        # ✅ correct → outside loop
        result["open_ports"] = enriched_ports

        # now safe to check scan status
        error_msg = (result.get("error") or "").lower().strip()

        if ("unreachable" in error_msg or "timeout" in error_msg or "failed" in error_msg):
            status = "unreachable"
        elif enriched_ports:   # use enriched list, not open_ports
            status = "completed"
        elif not enriched_ports and not error_msg:
            status = "no open ports"
        else:
            status = "unreachable"

        db = SessionLocal()
        new_scan = Scan(
            user_id=user_id,
            status=status,
            note=f"{device_name} ({ip})",
            findings=result,
            date=datetime.datetime.now()
        )
        db.add(new_scan)
        db.commit()
        db.close()

        progress["value"] = 100
        progress_label.config(text="Scan Complete ✅")

        if status == "unreachable":
            messagebox.showwarning("Host Unreachable", f"{ip} appears offline or not reachable.")
        elif status == "no open ports":
            messagebox.showinfo("Scan Result", f"{ip} is reachable but has no open ports (safe).")
        elif status == "completed":
            messagebox.showinfo("Scan Result", f"{ip} scan completed successfully — vulnerabilities found.")
        else:
            messagebox.showerror("Scan Failed", f"Unknown scan result for {ip}.")

        refresh_table(tree, user_id)

        db = SessionLocal()
        scans = db.query(Scan).filter(Scan.user_id == user_id).all()
        db.close()

        total = len(scans)
        vulnerable = sum(1 for s in scans if s.status == "completed")
        safe = sum(1 for s in scans if s.status == "no open ports")
        unreachable = sum(1 for s in scans if s.status == "unreachable")

        chart_ax.clear()
        if total > 0:
            chart_ax.pie(
                [safe, unreachable, vulnerable],
                labels=["Safe", "Unreachable", "Vulnerable"],
                colors=["#4caf50", "#ffeb3b", "#e53935"],
                autopct="%1.0f%%"
            )
        else:
            chart_ax.pie([1], labels=["No Data"], colors=["#ccc"])
        chart_canvas.draw()

        if vulnerable == 0:
            risk_label.config(text="Risk Level: LOW", fg="#4caf50")
        elif vulnerable <= 2:
            risk_label.config(text="Risk Level: MEDIUM", fg="#ff9800")
        else:
            risk_label.config(text="Risk Level: HIGH", fg="#e53935")

    except Exception as e:
        messagebox.showerror("Error", f"Scan failed: {e}")
        progress_label.config(text="Scan failed ❌")


def refresh_table(tree, user_id):
    try:
        for item in tree.get_children():
            tree.delete(item)
        db = SessionLocal()
        scans = db.query(Scan).filter(Scan.user_id == user_id).all()
        for s in scans:
            ports = ", ".join([str(p.get("port")) for p in s.findings.get("open_ports", [])]) if s.findings else "-"
            if "(" in s.note and ")" in s.note:
                device_part, ip_part = s.note.split("(", 1)
                device_name = device_part.strip()
                ip_addr = ip_part.replace(")", "").strip()
            else:
                device_name = s.note
                ip_addr = "-"
            values = (s.id, device_name, ip_addr, s.status, s.date, ports)
            tag = "safe" if s.status == "no open ports" else "unreachable" if s.status == "unreachable" else "vulnerable"
            tree.insert("", "end", values=values, tags=(tag,))
        tree.tag_configure("safe", background="#e8f5e9")
        tree.tag_configure("unreachable", background="#fff8e1")
        tree.tag_configure("vulnerable", background="#ffebee")
        db.close()
    except Exception as e:
        messagebox.showerror("Error", f"Failed to refresh table:\n{e}")


def export_report(user_id):
    try:
        db = SessionLocal()
        scans = db.query(Scan).filter(Scan.user_id == user_id).all()
        if not scans:
            messagebox.showwarning("No Data", "No scans available to export.")
            db.close()
            return
        filepath = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            title="Save Report As"
        )
        if filepath:
            generate_pdf_report(scans, filepath)
            messagebox.showinfo("Success", f"Report exported to:\n{filepath}")
        db.close()
    except Exception as e:
        messagebox.showerror("Error", f"Failed to export report:\n{e}")


def open_scan_details(tree):
    selected_item = tree.selection()
    if not selected_item:
        messagebox.showinfo("Info", "Please select a scan record to view details.")
        return

    item = tree.item(selected_item[0])
    scan_id = item["values"][0]

    db = SessionLocal()
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    db.close()

    if not scan:
        messagebox.showerror("Error", "Scan record not found.")
        return

    findings = scan.findings or {}
    ip = findings.get("ip", "Unknown IP")
    open_ports = findings.get("open_ports", [])
    severity = findings.get("severity", {})
    sev_level = severity.get("level", "Unknown")
    sev_desc = severity.get("description", "-")

    # ========== WINDOW UI ==========
    detail_win = Toplevel()
    detail_win.title(f"Scan Details - {scan.note}")
    detail_win.geometry("720x500")
    detail_win.configure(bg="white")

    tk.Label(detail_win, text=f"Scan Details for {scan.note}",
             font=("Segoe UI", 14, "bold"), bg="white", fg="#1a237e").pack(pady=10)

    text_area = Text(detail_win, wrap="word", bg="white", font=("Consolas", 11))
    text_area.pack(padx=15, pady=10, fill="both", expand=True)

    scrollbar = Scrollbar(text_area, command=text_area.yview)
    text_area.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")

    # ========== HEADER ==========
    text_area.insert(END, f"Open Ports for {ip}:\n\n")

    # ========== PORT DETAILS ==========
    for p in open_ports:
        port = p.get("port")
        service = p.get("service", "unknown")

        # Lookup port info from your PORT_INFO dictionary
        info = PORT_INFO.get(port, {
            "service": service,
            "description": "No description available.",
            "risk": "Unknown risk level."
        })

        text_area.insert(END, f"• Port {port} ({info['service']})\n")
        text_area.insert(END, f"  Description: {info['description']}\n")
        text_area.insert(END, f"  Risk Level: {info['risk']}\n\n")

    # ========== SEVERITY ==========
    text_area.insert(END, f"Overall Severity: {sev_level}\n")

    text_area.config(state="disabled")

# ==================================================
# ENTRY POINT
# ==================================================
if __name__ == "__main__":
    login_window()
