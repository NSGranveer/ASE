from flask import Flask, request, jsonify
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import binascii

app = Flask(__name__)

# Helper function for padding selection
def apply_padding(data, block_size, padding_type):
    if padding_type.upper() == "PKCS7":
        return pad(data, block_size)
    elif padding_type.upper() == "ZEROPADDING":
        padding_len = block_size - (len(data) % block_size)
        return data + b"\x00" * padding_len
    elif padding_type.upper() == "NOPADDING":
        return data
    else:
        raise ValueError("Invalid padding type")

def remove_padding(data, block_size, padding_type):
    if padding_type.upper() == "PKCS7":
        return unpad(data, block_size)
    elif padding_type.upper() == "ZEROPADDING":
        return data.rstrip(b"\x00")
    elif padding_type.upper() == "NOPADDING":
        return data
    else:
        raise ValueError("Invalid padding type")

# Encryption endpoint
@app.route("/encrypt", methods=["POST"])
def encrypt():
    try:
        data = request.json
        plaintext = data.get("plaintext")
        mode = data.get("mode", "ECB").upper()
        padding_type = data.get("padding", "PKCS7")
        key_size = int(data.get("key_size", 128))
        key = data.get("key")
        iv = data.get("iv")  # needed for CBC

        # Convert inputs
        key_bytes = bytes.fromhex(key)
        plaintext_bytes = plaintext.encode()

        # Mode selection
        if mode == "ECB":
            cipher = AES.new(key_bytes, AES.MODE_ECB)
        elif mode == "CBC":
            if not iv:
                return jsonify({"error": "IV is required for CBC mode"}), 400
            iv_bytes = bytes.fromhex(iv)
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        else:
            return jsonify({"error": "Unsupported mode"}), 400

        # Apply padding
        padded_data = apply_padding(plaintext_bytes, AES.block_size, padding_type)

        # Encrypt
        ciphertext = cipher.encrypt(padded_data)

        return jsonify({
            "ciphertext": ciphertext.hex()
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500

# Decryption endpoint
@app.route("/decrypt", methods=["POST"])
def decrypt():
    try:
        data = request.json
        ciphertext = data.get("ciphertext")
        mode = data.get("mode", "ECB").upper()
        padding_type = data.get("padding", "PKCS7")
        key_size = int(data.get("key_size", 128))
        key = data.get("key")
        iv = data.get("iv")

        # Convert inputs
        key_bytes = bytes.fromhex(key)
        ciphertext_bytes = bytes.fromhex(ciphertext)

        # Mode selection
        if mode == "ECB":
            cipher = AES.new(key_bytes, AES.MODE_ECB)
        elif mode == "CBC":
            if not iv:
                return jsonify({"error": "IV is required for CBC mode"}), 400
            iv_bytes = bytes.fromhex(iv)
            cipher = AES.new(key_bytes, AES.MODE_CBC, iv_bytes)
        else:
            return jsonify({"error": "Unsupported mode"}), 400

        # Decrypt
        decrypted_data = cipher.decrypt(ciphertext_bytes)

        # Remove padding
        plaintext_bytes = remove_padding(decrypted_data, AES.block_size, padding_type)

        return jsonify({
            "plaintext": plaintext_bytes.decode(errors="ignore")
        })

    except Exception as e:
        return jsonify({"error": str(e)}), 500

if __name__ == "__main__":
    app.run(debug=True)
