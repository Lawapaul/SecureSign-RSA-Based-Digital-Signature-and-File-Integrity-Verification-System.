from flask import Flask, render_template, request
import os, json, time, shutil
import uuid
from werkzeug.utils import secure_filename
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature

app = Flask(__name__)

PROJECT_TITLE = "SecureSign: RSA-Based Digital Signature and File Integrity Verification System"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
UPLOAD_FOLDER = os.path.join(DATA_DIR, "uploads")
SIGN_FOLDER = os.path.join(DATA_DIR, "signatures")
KEY_FOLDER = os.path.join(DATA_DIR, "keys")
LOG_DIR = os.path.join(DATA_DIR, "logs")
CONFIG_DIR = os.path.join(DATA_DIR, "config")
USERS_PATH = os.path.join(CONFIG_DIR, "users.json")
LOGS_PATH = os.path.join(LOG_DIR, "app.log")
DEBUG_LOG_PATH = os.path.join(LOG_DIR, "debug.log")


def ensure_directories():
    for path in (DATA_DIR, UPLOAD_FOLDER, SIGN_FOLDER, KEY_FOLDER, LOG_DIR, CONFIG_DIR):
        os.makedirs(path, exist_ok=True)


def migrate_legacy_paths():
    legacy_to_current = {
        os.path.join(BASE_DIR, "uploads"): UPLOAD_FOLDER,
        os.path.join(BASE_DIR, "signatures"): SIGN_FOLDER,
        os.path.join(BASE_DIR, "keys"): KEY_FOLDER,
    }
    for legacy_dir, current_dir in legacy_to_current.items():
        if not os.path.isdir(legacy_dir):
            continue
        for name in os.listdir(legacy_dir):
            src = os.path.join(legacy_dir, name)
            dst = os.path.join(current_dir, name)
            if os.path.exists(dst):
                continue
            shutil.move(src, dst)
        if not os.listdir(legacy_dir):
            os.rmdir(legacy_dir)

    legacy_users = os.path.join(BASE_DIR, "users.json")
    if os.path.exists(legacy_users) and not os.path.exists(USERS_PATH):
        shutil.move(legacy_users, USERS_PATH)

    legacy_logs = os.path.join(BASE_DIR, "logs.txt")
    if os.path.exists(legacy_logs) and not os.path.exists(LOGS_PATH):
        shutil.move(legacy_logs, LOGS_PATH)


ensure_directories()
migrate_legacy_paths()

def _default_users():
    return {"admin": "admin_public.pem"}


def load_users() -> dict:
    if not os.path.exists(USERS_PATH):
        users = _default_users()
        with open(USERS_PATH, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=4)
        return users

    try:
        with open(USERS_PATH, "r", encoding="utf-8") as f:
            raw = f.read().strip()
    except Exception:
        raw = ""

    if not raw:
        users = _default_users()
        with open(USERS_PATH, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=4)
        return users

    try:
        data = json.loads(raw)
    except Exception:
        users = _default_users()
        with open(USERS_PATH, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=4)
        return users

    if isinstance(data, dict) and data:
        return data

    if isinstance(data, dict) and not data:
        users = _default_users()
        with open(USERS_PATH, "w", encoding="utf-8") as f:
            json.dump(users, f, indent=4)
        return users

    if isinstance(data, list):
        names = [str(x).strip() for x in data if str(x).strip()]
        if not names:
            users = _default_users()
            with open(USERS_PATH, "w", encoding="utf-8") as f:
                json.dump(users, f, indent=4)
            return users
        return {name: f"{name}_public.pem" for name in names}

    return _default_users()


users = load_users()

def generate_key_pair_for_user(user):
    priv_path = os.path.join(KEY_FOLDER, f"{user}_private.pem")
    pub_path = os.path.join(KEY_FOLDER, f"{user}_public.pem")

    if not os.path.exists(priv_path):
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        public_key = private_key.public_key()

        with open(priv_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption()
            ))

        with open(pub_path, "wb") as f:
            f.write(public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ))


def generate_keys():
    for user in users.keys():
        generate_key_pair_for_user(user)


def save_users():
    with open(USERS_PATH, "w", encoding="utf-8") as f:
        json.dump(users, f, indent=4)

generate_keys()

def log_event(msg: str) -> None:
    try:
        with open(LOGS_PATH, "a", encoding="utf-8") as f:
            f.write(f"[{time.ctime()}] {msg}\n")
    except Exception:
        pass

def hash_file(path):
    with open(path, "rb") as f:
        data = f.read()
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def hash_bytes(data: bytes):
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def read_signature_metadata(filename: str, signer: str):
    meta_path = os.path.join(SIGN_FOLDER, f"{filename}__{signer}.meta.json")
    if not os.path.exists(meta_path):
        return None
    try:
        with open(meta_path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def get_last_logs():
    logs = []
    if os.path.exists(LOGS_PATH):
        with open(LOGS_PATH, "r", encoding="utf-8") as f:
            logs = f.readlines()[-5:]
    return logs


def debug_log(run_id, hypothesis_id, location, message, data):
    # region agent log
    try:
        payload = {
            "sessionId": "5c6acb",
            "id": f"log_{int(time.time() * 1000)}_{uuid.uuid4().hex[:6]}",
            "timestamp": int(time.time() * 1000),
            "runId": run_id,
            "hypothesisId": hypothesis_id,
            "location": location,
            "message": message,
            "data": data,
        }
        with open(DEBUG_LOG_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(payload) + "\n")
    except Exception:
        pass
    # endregion


def find_signer_for_file(filename):
    prefix = f"{filename}__"
    suffix = ".meta.json"
    try:
        for name in os.listdir(SIGN_FOLDER):
            if not name.startswith(prefix) or not name.endswith(suffix):
                continue
            signer = name[len(prefix):-len(suffix)]
            return signer
    except Exception:
        return None
    return None


def resolve_file_for_action(action: str, uploaded):
    filename = secure_filename(uploaded.filename) if uploaded and uploaded.filename else ""
    if not filename:
        return None, None, "Invalid filename."

    stored_path = os.path.join(UPLOAD_FOLDER, filename)

    if action == "sign":
        uploaded.save(stored_path)
        return filename, stored_path, None

    if action == "verify":
        if os.path.exists(stored_path):
            return filename, stored_path, None

        uploaded.stream.seek(0)
        file_bytes = uploaded.read()
        if not file_bytes:
            return None, None, "Please upload a file."

        temp_path = os.path.join(UPLOAD_FOLDER, f"__verify_tmp__{uuid.uuid4().hex}_{filename}")
        try:
            with open(temp_path, "wb") as f:
                f.write(file_bytes)
            return filename, temp_path, None
        except Exception:
            return None, None, "Could not read file for verification."

    if action == "tamper":
        if os.path.exists(stored_path):
            return filename, stored_path, None
        uploaded.save(stored_path)
        return filename, stored_path, None

    uploaded.save(stored_path)
    return filename, stored_path, None

@app.route("/", methods=["GET", "POST"])
def index():
    global users
    users = load_users()
    message = ""
    hash_val = ""
    times = ""

    if request.method == "POST":
        try:
            action = request.form.get("action", "").strip()
            user = request.form.get("user", "").strip()
            allowed_verifier = request.form.get("allowed_verifier", "").strip()
            new_user = request.form.get("new_user", "").strip().lower().replace(" ", "_")
            run_id = request.form.get("debug_run_id", "pre-fix")

            # region agent log
            debug_log(
                run_id,
                "H1",
                "app.py:index:request_start",
                "POST request received",
                {
                    "action": action,
                    "user": user,
                    "allowed_verifier": allowed_verifier,
                    "new_user": new_user,
                    "users_count": len(users),
                },
            )
            # endregion

            if action == "add_user":
                if not new_user:
                    message = "Enter a username first."
                elif not new_user.replace("_", "").isalnum():
                    message = "Username should contain only letters, numbers, and _."
                elif new_user in users:
                    message = f"User '{new_user}' already exists."
                else:
                    users[new_user] = f"{new_user}_public.pem"
                    save_users()
                    generate_key_pair_for_user(new_user)
                    users = load_users()
                    message = f"User '{new_user}' added."
                    log_event(f"New user added: {new_user}")
                # region agent log
                debug_log(
                    run_id,
                    "H2",
                    "app.py:index:add_user_result",
                    "Add user flow completed",
                    {
                        "new_user": new_user,
                        "message": message,
                        "exists_in_users": new_user in users,
                        "users_keys": sorted(list(users.keys())),
                    },
                )
                # endregion
                return render_template(
                    "index.html",
                    users=users.keys(),
                    project_title=PROJECT_TITLE,
                    message=message,
                    hash_val=hash_val,
                    times=times,
                    logs=get_last_logs(),
                )

            uploaded = request.files.get("file")
            if uploaded is None or not uploaded.filename:
                message = "Please upload a file."
                log_event("Upload missing (no file).")
            elif not user or user not in users:
                message = "Invalid user selected."
                log_event(f"Invalid user: {user!r}")
            else:
                filename = secure_filename(uploaded.filename)
                if not filename:
                    message = "Invalid filename."
                    log_event(f"Invalid filename from upload: {uploaded.filename!r}")
                else:
                    stored_target = os.path.join(UPLOAD_FOLDER, filename)
                    existed_before_action = os.path.exists(stored_target)
                    filepath = None
                    remove_after_action = False

                    try:
                        filename, filepath, file_error = resolve_file_for_action(action, uploaded)
                        if file_error:
                            message = file_error
                        else:
                            remove_after_action = filepath != stored_target

                            start = time.time()
                            file_hash = hash_file(filepath)
                            hash_time = time.time() - start
                            hash_val = file_hash.hex()[:20] + "..."
                            # region agent log
                            debug_log(
                                run_id,
                                "H6",
                                "app.py:index:file_saved_and_hashed",
                                "File resolved and hashed for action",
                                {
                                    "filename": filename,
                                    "filepath": filepath,
                                    "stored_target": stored_target,
                                    "existed_before_action": existed_before_action,
                                    "size_after_resolve": os.path.getsize(filepath) if os.path.exists(filepath) else -1,
                                    "hash_prefix": file_hash.hex()[:20],
                                    "action": action,
                                    "uses_temp_file": remove_after_action,
                                },
                            )
                            # endregion

                            signer = user
                            if not allowed_verifier or allowed_verifier not in users:
                                allowed_verifier = signer

                            metadata = f"{filename}|{signer}|{allowed_verifier}".encode("utf-8")

                            if action == "sign":
                                start = time.time()

                                priv_path = os.path.join(KEY_FOLDER, f"{signer}_private.pem")
                                if not os.path.exists(priv_path):
                                    message = "Private key missing."
                                    log_event(f"Private key missing for {signer}")
                                else:
                                    with open(priv_path, "rb") as f:
                                        private_key = serialization.load_pem_private_key(f.read(), password=None)

                                    signature = private_key.sign(
                                        file_hash + metadata,
                                        padding.PSS(
                                            mgf=padding.MGF1(hashes.SHA256()),
                                            salt_length=padding.PSS.MAX_LENGTH,
                                        ),
                                        hashes.SHA256(),
                                    )

                                    sig_path_user = os.path.join(SIGN_FOLDER, f"{filename}__{signer}.sig")
                                    sig_path_legacy = os.path.join(SIGN_FOLDER, f"{filename}.sig")
                                    with open(sig_path_user, "wb") as f:
                                        f.write(signature)
                                    with open(sig_path_legacy, "wb") as f:
                                        f.write(signature)

                                    meta_path = os.path.join(SIGN_FOLDER, f"{filename}__{signer}.meta.json")
                                    with open(meta_path, "w", encoding="utf-8") as f:
                                        json.dump(
                                            {
                                                "filename": filename,
                                                "signer": signer,
                                                "allowed_verifier": allowed_verifier,
                                                "algorithm": "RSA-PSS-SHA256",
                                            },
                                            f,
                                            indent=2,
                                        )

                                    sign_time = time.time() - start
                                    message = "File signed."
                                    times = f"Hash: {hash_time:.4f}s | Sign: {sign_time:.4f}s"
                                    log_event(f"{signer} signed {filename} (allowed verifier: {allowed_verifier})")
                                    # region agent log
                                    debug_log(
                                        run_id,
                                        "H3",
                                        "app.py:index:sign_saved",
                                        "Signature and metadata saved",
                                        {
                                            "filename": filename,
                                            "signer": signer,
                                            "allowed_verifier": allowed_verifier,
                                            "meta_path": meta_path,
                                            "sig_path_user": sig_path_user,
                                        },
                                    )
                                    # endregion

                            elif action == "verify":
                                start = time.time()

                                verifier = user
                                signer = find_signer_for_file(filename)
                                if not signer:
                                    # fallback for old behavior where signer was same as current user
                                    signer = verifier
                                pub_path = os.path.join(KEY_FOLDER, f"{signer}_public.pem")
                                if not os.path.exists(pub_path):
                                    message = "Public key missing."
                                    log_event(f"Public key missing for signer {signer}")
                                else:
                                    with open(pub_path, "rb") as f:
                                        public_key = serialization.load_pem_public_key(f.read())

                                    sig_path_user = os.path.join(SIGN_FOLDER, f"{filename}__{signer}.sig")
                                    sig_path_legacy = os.path.join(SIGN_FOLDER, f"{filename}.sig")
                                    sig_path = None
                                    if os.path.exists(sig_path_user):
                                        sig_path = sig_path_user
                                    elif os.path.exists(sig_path_legacy):
                                        sig_path = sig_path_legacy

                                    if not sig_path:
                                        message = "No signature found."
                                    else:
                                        with open(sig_path, "rb") as f:
                                            signature = f.read()

                                        meta = read_signature_metadata(filename, signer)
                                        required_verifier = meta.get("allowed_verifier") if isinstance(meta, dict) else signer
                                        # region agent log
                                        debug_log(
                                            run_id,
                                            "H4",
                                            "app.py:index:verify_precheck",
                                            "Verify precheck values",
                                            {
                                                "filename": filename,
                                                "verifier": verifier,
                                                "selected_signer": signer,
                                                "required_verifier": required_verifier,
                                                "meta_found": isinstance(meta, dict),
                                            },
                                        )
                                        # endregion
                                        if required_verifier and verifier != required_verifier:
                                            message = f"Access denied. Only '{required_verifier}' can verify this file."
                                            log_event(
                                                f"Unauthorized verify attempt: verifier={verifier}, signer={signer}, file={filename}"
                                            )
                                            verify_time = time.time() - start
                                            times = f"Hash: {hash_time:.4f}s | Verify: {verify_time:.4f}s"
                                            return render_template(
                                                "index.html",
                                                users=users.keys(),
                                                project_title=PROJECT_TITLE,
                                                message=message,
                                                hash_val=hash_val,
                                                times=times,
                                                logs=get_last_logs(),
                                            )

                                        try:
                                            verify_metadata = f"{filename}|{signer}|{required_verifier}".encode("utf-8")
                                            public_key.verify(
                                                signature,
                                                file_hash + verify_metadata,
                                                padding.PSS(
                                                    mgf=padding.MGF1(hashes.SHA256()),
                                                    salt_length=padding.PSS.MAX_LENGTH,
                                                ),
                                                hashes.SHA256(),
                                            )
                                            message = "Verified. File is authentic."
                                            log_event(f"{verifier} verified {filename} signed by {signer}")
                                            # region agent log
                                            debug_log(
                                                run_id,
                                                "H5",
                                                "app.py:index:verify_success",
                                                "Verify succeeded",
                                                {
                                                    "filename": filename,
                                                    "verifier": verifier,
                                                    "signer": signer,
                                                    "required_verifier": required_verifier,
                                                    "mode": "new_metadata",
                                                },
                                            )
                                            # endregion
                                        except InvalidSignature:
                                            try:
                                                public_key.verify(
                                                    signature,
                                                    file_hash + f"{filename}|{signer}".encode("utf-8"),
                                                    padding.PSS(
                                                        mgf=padding.MGF1(hashes.SHA256()),
                                                        salt_length=padding.PSS.MAX_LENGTH,
                                                    ),
                                                    hashes.SHA256(),
                                                )
                                                message = "Verified (legacy signature format)."
                                                log_event(f"{verifier} verified legacy signature for {filename} signed by {signer}")
                                                # region agent log
                                                debug_log(
                                                    run_id,
                                                    "H5",
                                                    "app.py:index:verify_success_legacy",
                                                    "Verify succeeded in legacy mode",
                                                    {
                                                        "filename": filename,
                                                        "verifier": verifier,
                                                        "signer": signer,
                                                        "required_verifier": required_verifier,
                                                        "mode": "legacy_metadata",
                                                    },
                                                )
                                                # endregion
                                            except InvalidSignature:
                                                message = "Attack detected (tampering or wrong key)."
                                                log_event(f"Attack detected on {filename}")
                                                # region agent log
                                                debug_log(
                                                    run_id,
                                                    "H5",
                                                    "app.py:index:verify_failed",
                                                    "Verify failed with invalid signature",
                                                    {
                                                        "filename": filename,
                                                        "verifier": verifier,
                                                        "signer": signer,
                                                        "required_verifier": required_verifier,
                                                    },
                                                )
                                                # endregion

                                verify_time = time.time() - start
                                times = f"Hash: {hash_time:.4f}s | Verify: {verify_time:.4f}s"

                            elif action == "tamper":
                                start = time.time()
                                try:
                                    before_hash = hash_file(filepath).hex()[:20]
                                    with open(filepath, "ab") as f:
                                        f.write(b" HACKED")
                                    after_hash = hash_file(filepath).hex()[:20]
                                except Exception:
                                    message = "Could not tamper with file."
                                    log_event(f"{user} tamper failed for {filename}")
                                else:
                                    tamper_time = time.time() - start
                                    message = "File Tampered!"
                                    times = f"Hash: {hash_time:.4f}s | Tamper: {tamper_time:.4f}s"
                                    log_event(f"{user} tampered {filename}")
                                    # region agent log
                                    debug_log(
                                        run_id,
                                        "H7",
                                        "app.py:index:tamper_done",
                                        "Tamper action completed",
                                        {
                                            "filename": filename,
                                            "before_hash": before_hash,
                                            "after_hash": after_hash,
                                            "size_after_tamper": os.path.getsize(filepath) if os.path.exists(filepath) else -1,
                                        },
                                    )
                                    # endregion

                            else:
                                message = "Invalid action."
                                log_event(f"Invalid action: {action!r}")
                    finally:
                        if remove_after_action and filepath and os.path.exists(filepath):
                            try:
                                os.remove(filepath)
                            except Exception:
                                pass

        except Exception as e:
            message = f"Error: {str(e)}"
            log_event(f"Request error: {e!r}")

    return render_template(
        "index.html",
        users=users.keys(),
        project_title=PROJECT_TITLE,
        message=message,
        hash_val=hash_val,
        times=times,
        logs=get_last_logs(),
    )

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000, debug=True, use_reloader=False)
