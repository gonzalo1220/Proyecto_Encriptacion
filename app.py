from flask import Flask, render_template, request, redirect, url_for, session, flash
import sqlite3
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os
from encryption import encrypt_message, decrypt_message, load_key

app = Flask(__name__)
app.secret_key = os.urandom(24)

DB_FILE = "data.db"

def get_db_connection():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    # Ensure database and required columns/tables exist. This will perform a simple migration
    # for existing databases by adding missing columns instead of recreating the file.
    conn = get_db_connection()
    cur = conn.cursor()
    # Create users table if missing (base columns)
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )
        """
    )
    # Add privkey/pubkey columns if they don't exist
    cur.execute("PRAGMA table_info(users)")
    existing = [row[1] for row in cur.fetchall()]
    if "privkey" not in existing:
        try:
            cur.execute("ALTER TABLE users ADD COLUMN privkey BLOB")
        except Exception:
            pass
    if "pubkey" not in existing:
        try:
            cur.execute("ALTER TABLE users ADD COLUMN pubkey BLOB")
        except Exception:
            pass

    # Create passwords table if missing
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS passwords (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            title TEXT,
            login TEXT,
            encrypted TEXT NOT NULL,
            created_at TEXT,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
        """
    )
    conn.commit()
    conn.close()


init_db()

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        if not username or not password:
            flash("Usuario y contraseña requeridos.")
            return redirect(url_for("register"))

        pw_hash = generate_password_hash(password)
        # generate ECC keypair for user
        from encryption import generate_ecc_keypair
        priv_pem, pub_pem = generate_ecc_keypair()
        conn = get_db_connection()
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, privkey, pubkey) VALUES (?, ?, ?, ?)",
                (username, pw_hash, priv_pem, pub_pem),
            )
            conn.commit()
            flash("Registro exitoso. Inicia sesión.")
            return redirect(url_for("login"))
        except sqlite3.IntegrityError:
            flash("El usuario ya existe.")
        finally:
            conn.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form["username"].strip()
        password = request.form["password"]
        conn = get_db_connection()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("dashboard"))
        flash("Usuario o contraseña incorrectos.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
def dashboard():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    conn = get_db_connection()
    rows = conn.execute("SELECT * FROM passwords WHERE user_id = ? ORDER BY id DESC", (uid,)).fetchall()
    conn.close()
    # decrypted_map: id -> plaintext if user requested decrypt
    decrypted_map = session.pop("decrypted_map", {})
    return render_template("dashboard.html", passwords=rows, decrypted_map=decrypted_map)


@app.route("/add_password", methods=["GET", "POST"])
def add_password():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        login_field = request.form.get("login", "").strip()
        password_plain = request.form.get("password", "")
        if not password_plain:
            flash("La contraseña no puede estar vacía.")
            return redirect(url_for("add_password"))
        # fetch user's public key and use ECC encryption
        conn = get_db_connection()
        user = conn.execute("SELECT pubkey FROM users WHERE id = ?", (uid,)).fetchone()
        if user and user["pubkey"]:
            from encryption import encrypt_ecc
            encrypted = encrypt_ecc(password_plain, user["pubkey"])
        else:
            # fallback to symmetric Fernet
            encrypted = encrypt_message(password_plain)
        conn = get_db_connection()
        conn.execute(
            "INSERT INTO passwords (user_id, title, login, encrypted, created_at) VALUES (?, ?, ?, ?, ?)",
            (uid, title, login_field, encrypted, datetime.utcnow().isoformat()),
        )
        conn.commit()
        conn.close()
        flash("Contraseña guardada (encriptada).")
        return redirect(url_for("dashboard"))

    return render_template("add_password.html")


@app.route("/decrypt", methods=["POST"])
def decrypt():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    pwd_id = request.form.get("pwd_id")
    # If account_password not provided, require verification via confirm_decrypt
    account_password = request.form.get("account_password")
    if not account_password:
        # redirect to confirmation page which asks for account password
        return redirect(url_for('confirm_decrypt', pwd_id=pwd_id))
    if not pwd_id:
        return redirect(url_for("dashboard"))
    conn = get_db_connection()
    row = conn.execute("SELECT * FROM passwords WHERE id = ? AND user_id = ?", (pwd_id, uid)).fetchone()
    if not row:
        conn.close()
        flash("Elemento no encontrado.")
        return redirect(url_for("dashboard"))
    # verify account password
    user = conn.execute("SELECT password_hash, privkey FROM users WHERE id = ?", (uid,)).fetchone()
    conn.close()
    if not user or not check_password_hash(user["password_hash"], account_password):
        flash("Contraseña de cuenta incorrecta. No autorizado.")
        return redirect(url_for('confirm_decrypt', pwd_id=pwd_id))

    # try ECC decrypt using user's private key
    plaintext = ""
    if user and user["privkey"]:
        from encryption import decrypt_ecc
        plaintext = decrypt_ecc(row["encrypted"], user["privkey"]) or ""
    if not plaintext:
        # fallback to Fernet
        plaintext = decrypt_message(row["encrypted"]) or "(No se pudo desencriptar)"
    # store in session to show after redirect
    decrypted_map = {str(row["id"]): plaintext}
    session["decrypted_map"] = decrypted_map
    return redirect(url_for("dashboard"))


@app.route("/decrypt_manual", methods=["GET", "POST"])
def decrypt_manual():
    uid = session.get("user_id")
    if not uid:
        return redirect(url_for("login"))
    result = None
    ciphertext = None
    if request.method == "POST":
        ciphertext = request.form.get("ciphertext", "").strip()
        account_password = request.form.get("account_password", "")
        if not ciphertext:
            flash("Proporciona el texto encriptado.")
            return redirect(url_for("decrypt_manual"))
        # verify user's account password first
        conn = get_db_connection()
        user = conn.execute("SELECT password_hash, privkey FROM users WHERE id = ?", (uid,)).fetchone()
        conn.close()
        if not user or not check_password_hash(user["password_hash"], account_password):
            flash("Contraseña de cuenta incorrecta. No autorizado.")
            return render_template("decrypt_manual.html", result=None, ciphertext=ciphertext)

        plaintext = ""
        if user and user["privkey"]:
            from encryption import decrypt_ecc
            plaintext = decrypt_ecc(ciphertext, user["privkey"]) or ""
        if not plaintext:
            plaintext = decrypt_message(ciphertext) or "(No se pudo desencriptar)"
        result = plaintext

    return render_template("decrypt_manual.html", result=result, ciphertext=ciphertext)


@app.route('/confirm_decrypt', methods=['GET', 'POST'])
def confirm_decrypt():
    uid = session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    if request.method == 'GET':
        pwd_id = request.args.get('pwd_id')
        if not pwd_id:
            return redirect(url_for('dashboard'))
        return render_template('confirm_decrypt.html', pwd_id=pwd_id)

    # POST: verify account password and decrypt
    pwd_id = request.form.get('pwd_id')
    account_password = request.form.get('account_password', '')
    if not pwd_id or not account_password:
        flash('Faltan datos.')
        return redirect(url_for('dashboard'))

    conn = get_db_connection()
    user = conn.execute('SELECT password_hash, privkey FROM users WHERE id = ?', (uid,)).fetchone()
    row = conn.execute('SELECT * FROM passwords WHERE id = ? AND user_id = ?', (pwd_id, uid)).fetchone()
    conn.close()

    if not user or not check_password_hash(user['password_hash'], account_password):
        flash('Contraseña de cuenta incorrecta. No autorizado.')
        return redirect(url_for('confirm_decrypt', pwd_id=pwd_id))

    if not row:
        flash('Elemento no encontrado.')
        return redirect(url_for('dashboard'))

    plaintext = ''
    if user and user['privkey']:
        from encryption import decrypt_ecc
        plaintext = decrypt_ecc(row['encrypted'], user['privkey']) or ''
    if not plaintext:
        plaintext = decrypt_message(row['encrypted']) or '(No se pudo desencriptar)'

    decrypted_map = {str(row['id']): plaintext}
    session['decrypted_map'] = decrypted_map
    return redirect(url_for('dashboard'))


@app.route('/delete_password', methods=['POST'])
def delete_password():
    uid = session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    pwd_id = request.form.get('pwd_id')
    if not pwd_id:
        flash('ID de contraseña faltante.')
        return redirect(url_for('dashboard'))
    conn = get_db_connection()
    row = conn.execute('SELECT id, user_id FROM passwords WHERE id = ? AND user_id = ?', (pwd_id, uid)).fetchone()
    if not row:
        conn.close()
        flash('Elemento no encontrado o no autorizado.')
        return redirect(url_for('dashboard'))
    conn.execute('DELETE FROM passwords WHERE id = ?', (pwd_id,))
    conn.commit()
    conn.close()
    flash('Entrada eliminada correctamente.')
    return redirect(url_for('dashboard'))


if __name__ == "__main__":
    # ensure key exists
    load_key()
    app.run(debug=True)
