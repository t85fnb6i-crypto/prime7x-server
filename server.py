import os
from flask import Flask, request, jsonify
import hmac, hashlib, time, json, os, secrets

app = Flask(__name__)
SECRET_FILE = "secret.txt"

if os.path.exists(SECRET_FILE):
    SECRET = os.environ.get("SECRET", open(SECRET_FILE).read().strip() if os.path.exists(SECRET_FILE) else "default-secret")
else:
    SECRET = secrets.token_hex(32)
    open(SECRET_FILE, "w").write(SECRET)

KEYS_FILE = "keys.json"

def load_keys():
    if not os.path.exists(KEYS_FILE):
        return {}
    return json.load(open(KEYS_FILE))

def save_keys(keys):
    json.dump(keys, open(KEYS_FILE, "w"), indent=2)

def generate_key(days=30):
    raw = secrets.token_hex(8).upper()
    key = f"BR-{raw[0:4]}-{raw[4:8]}-{raw[8:12]}-{raw[12:16]}"
    expiry = int(time.time()) + days * 86400
    sig = hmac.new(SECRET.encode(), f"{key}:{expiry}".encode(), hashlib.sha256).hexdigest()[:16]
    return f"{key}-{expiry}{sig}"

@app.route("/api/verify", methods=["POST"])
def verify():
    data = request.json
    key = data.get("key", "").strip()
    try:
        parts = key.rsplit("-", 1)
        base = parts[0]
        exp_sig = parts[1]
        expiry = int(exp_sig[:-16])
        sig = exp_sig[-16:]
    except:
        return jsonify(ok=False, reason="invalid key"), 400

    expected = hmac.new(SECRET.encode(), f"{base}:{expiry}".encode(), hashlib.sha256).hexdigest()[:16]
    if not hmac.compare_digest(sig, expected):
        return jsonify(ok=False, reason="invalid signature"), 403
    if time.time() > expiry:
        return jsonify(ok=False, reason="expired"), 403
    return jsonify(ok=True, expiry=expiry)

@app.route("/api/generate", methods=["POST"])
def generate():
    days = request.json.get("days", 30)
    key = generate_key(days)
    keys = load_keys()
    keys[key] = {"created": int(time.time()), "days": days}
    save_keys(keys)
    return jsonify(key=key)

@app.route("/api/keys", methods=["GET"])
def list_keys():
    return jsonify(load_keys())

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
