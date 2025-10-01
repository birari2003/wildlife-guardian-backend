from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
import shutil
import pymysql
from datetime import datetime, timedelta # MODIFIED: Import timedelta for token expiry
from functools import wraps # NEW: For creating decorators
import jwt # NEW: For handling JSON Web Tokens
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
import cv2
import pywhatkit

from predict import predict_image, predict_video

# === CONFIG ===
# DB_HOST = "localhost"
# DB_USER = "root"
# DB_PASS = "Gvb@4321"
# DB_NAME = "wildlife"
# UPLOAD_DIR = "uploads"
# PREDICTED_DIR = os.path.join(UPLOAD_DIR, "predicted")
# os.makedirs(UPLOAD_DIR, exist_ok=True)
# os.makedirs(PREDICTED_DIR, exist_ok=True)
# app.config['SECRET_KEY'] = 'MY_SECRET_KEY_123' 


DB_HOST = os.environ.get("DB_HOST", "localhost")
DB_USER = os.environ.get("DB_USER", "root")
DB_PASS = os.environ.get("DB_PASS", "")
DB_NAME = os.environ.get("DB_NAME", "wildlife")
UPLOAD_DIR = os.environ.get("UPLOAD_DIR", "uploads")
PREDICTED_DIR = os.path.join(UPLOAD_DIR, "predicted")
os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(PREDICTED_DIR, exist_ok=True)


# Flask app
app = Flask(__name__, static_folder=None)
CORS(app, resources={r"/*": {"origins": "*"}})
# NEW: Secret key for JWT. Change this to a random, secure string in production.
app.config['SECRET_KEY'] = os.environ.get("SECRET_KEY", "MY_SECRET_KEY_123")

# === MODIFIED WhatsApp Helper Function ===
# Now accepts the recipient's number as a parameter
def send_whatsapp_alert(recipient_number, animal, confidence, location):
    if animal.lower() == "no animal detected": return
    try:
        message_body = (f"🚨 *Wildlife Guardian Alert* 🚨\n\n"
                        f"A high-priority animal has been detected:\n\n"
                        f"🐾 *Animal:* {animal}\n"
                        f"🎯 *Confidence:* {confidence}\n"
                        f"📍 *Location:* {location}")
        
        # Ensure the number is in the correct format for pywhatkit
        full_recipient_number = f"+91{recipient_number}"

        pywhatkit.sendwhatmsg_instantly(
            phone_no=full_recipient_number, message=message_body,
            wait_time=15, tab_close=True)
        print(f"pywhatkit alert for '{animal}' sent successfully to {full_recipient_number}!")
    except Exception as e:
        print(f"--- ERROR: Failed to send pywhatkit alert: {e} ---")

# === DB helper functions (Unchanged) ===
def get_db_connection():
    return pymysql.connect(host=DB_HOST, user=DB_USER, password=DB_PASS, database=DB_NAME, cursorclass=pymysql.cursors.DictCursor, autocommit=True, charset='utf8mb4')

def create_user(username, email, password, contactNo):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            hashed_password = generate_password_hash(password)
            sql = "INSERT INTO users (username, email, password_hash, contactNo) VALUES (%s, %s, %s, %s)"
            cur.execute(sql, (username, email, hashed_password, contactNo))
            return cur.lastrowid
    finally:
        conn.close()

def get_user_by_contactNo(contactNo):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            sql = "SELECT * FROM users WHERE contactNo = %s LIMIT 1"
            cur.execute(sql, (contactNo,))
            return cur.fetchone()
    finally:
        conn.close()
        
# --- Detection DB Helpers (Unchanged) ---
def insert_detection(detected_animal, confidence, location, image_path):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            sql = "INSERT INTO detections (detected_animal, confidence, location, image_path) VALUES (%s, %s, %s, %s)"
            cur.execute(sql, (detected_animal, confidence, location, image_path))
            return cur.lastrowid
    finally:
        conn.close()

def fetch_all_detections(limit=100):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            sql = "SELECT * FROM detections ORDER BY created_at DESC LIMIT %s"
            cur.execute(sql, (limit,))
            return cur.fetchall()
    finally:
        conn.close()

# === NEW: Token Decorator ===
# This function checks for a valid token in the request header
def token_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        token = None
        if 'Authorization' in request.headers:
            # Expected format: "Bearer <token>"
            token = request.headers['Authorization'].split(" ")[1]
        
        if not token:
            return jsonify({'error': 'Authentication Token is missing!'}), 401
        
        try:
            # Decode the token using the secret key
            data = jwt.decode(token, app.config['SECRET_KEY'], algorithms=["HS256"])
            current_user = {
                'id': data['id'],
                'contactNo': data['contactNo']
            }
        except jwt.ExpiredSignatureError:
            return jsonify({'error': 'Token has expired!'}), 401
        except jwt.InvalidTokenError:
            return jsonify({'error': 'Invalid Token!'}), 401
        
        # Pass the decoded user info to the decorated route
        return f(current_user, *args, **kwargs)
    return decorated

# === AUTHENTICATION ROUTES ===
@app.route('/register', methods=['POST'])
def register():
    # ... (No changes in the register function)
    data = request.get_json()
    username = data.get('username')
    email = data.get('email')
    password = data.get('password')
    contactNo = data.get('contactNo')

    if not username or not email or not password or not contactNo:
        return jsonify({"error": "Missing username, email, password, or contactNo"}), 400

    if get_user_by_contactNo(contactNo):
        return jsonify({"error": "An account with this contactNo already exists"}), 409

    try:
        user_id = create_user(username, email, password, contactNo)
        return jsonify({"success": True, "message": "User registered successfully", "user_id": user_id}), 201
    except Exception as e:
        return jsonify({"error": f"Registration failed: {str(e)}"}), 500

# MODIFIED: /login now returns a JWT token
@app.route('/login', methods=['POST'])
def login():
    data = request.get_json()
    contactNo = data.get('contactNo')
    password = data.get('password')

    if not contactNo or not password:
        return jsonify({"error": "contactNo or password"}), 400

    user = get_user_by_contactNo(contactNo)

    if not user or not check_password_hash(user['password_hash'], password):
        return jsonify({"error": "Invalid contactNo or password"}), 401
    
    # NEW: Create a token if login is successful
    token = jwt.encode({
        'id': user['id'],
        'contactNo': user['contactNo'],
        'exp': datetime.utcnow() + timedelta(days=7) # Token expires in 7 days
    }, app.config['SECRET_KEY'], algorithm="HS256")

    # Return the token along with user info
    return jsonify({
        "success": True,
        "message": "Login successful",
        "token": token, # <-- The new token
        "user": {
            "id": user['id'],
            "username": user['username'],
            "email": user['email'],
            "contactNo": user['contactNo']
        }
    })

# === CORE APP ROUTES ===
@app.route('/')
def index():
    return "Wildlife Guardian API"

# MODIFIED: /predict is now a protected route
@app.route('/predict', methods=['POST'])
@token_required # <-- This decorator protects the route
def predict(current_user): # <-- The logged-in user's info is passed here
    if 'file' not in request.files: return jsonify({"error": "No file uploaded"}), 400
    file = request.files['file']
    if file.filename == '': return jsonify({"error": "Empty filename"}), 400

    # --- File saving and prediction logic (unchanged) ---
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S%f")
    original_filename = secure_filename(file.filename)
    filename = f"{timestamp}_{original_filename}"
    file_path = os.path.join(UPLOAD_DIR, filename)
    file.save(file_path)
    predicted_path, label, confidence = None, None, None

    try:
        if original_filename.lower().endswith(('.mp4', '.avi', '.mov', '.mkv')):
            label, confidence, best_frame = predict_video(file_path)
            if label is not None and best_frame is not None:
                base_name = os.path.splitext(original_filename)[0]
                predicted_filename = f"pred_{timestamp}_{base_name}.jpg"
                predicted_path = os.path.join(PREDICTED_DIR, predicted_filename)
                cv2.imwrite(predicted_path, best_frame)
        else:
            label, confidence = predict_image(file_path)
            predicted_filename = f"pred_{timestamp}_{original_filename}"
            predicted_path = os.path.join(PREDICTED_DIR, predicted_filename)
            shutil.copyfile(file_path, predicted_path)
    except Exception as e:
        if os.path.exists(file_path): os.remove(file_path)
        return jsonify({"error": f"Prediction failed: {str(e)}"}), 500

    # --- NEW: Conditional Logic for Saving to DB ---
    if label:
        label_clean = label.strip().lower()
        conf_str = f"{confidence*100:.2f}%" if isinstance(confidence, (float, int)) else str(confidence)
        location = request.form.get('location') or 'Camera 01 - Main Gate'
        
        # Define the confidence threshold
        CONFIDENCE_THRESHOLD = 0.9

        # Check if the detection is a valid animal above the threshold
        if label_clean != 'no animal detected' and isinstance(confidence, float) and confidence >= CONFIDENCE_THRESHOLD:
            # This block runs ONLY for high-confidence animal detections
            
            # 1. Send WhatsApp Alert for high-priority animals
            high_priority_animals = ['lion', 'tiger', 'leopard', 'elephant', 'bear']
            if label_clean in high_priority_animals:
                user_contact_no = current_user['contactNo']
                send_whatsapp_alert(user_contact_no, label, conf_str, location)

            # 2. Save to Database
            try:
                db_image_path = os.path.relpath(predicted_path, os.getcwd())
                new_id = insert_detection(label, conf_str, location, db_image_path)
                # Return a success response indicating the data was saved
                return jsonify({
                    "id": new_id,
                    "animal": label,
                    "confidence": conf_str,
                    "image_path": db_image_path,
                    "location": location,
                    "saved": True  # NEW: Flag to inform the client
                })
            except Exception as e:
                return jsonify({"error": f"DB insert failed: {str(e)}"}), 500
        else:
            # This block runs for "no animal detected" or low-confidence results
            # We don't save to the DB, but we still inform the client of the result.
            return jsonify({
                "animal": label,
                "confidence": conf_str,
                "location": location,
                "saved": False, # NEW: Flag to inform the client
                "message": "Detection did not meet threshold for saving."
            })
    else:
        # Case where the prediction model returned no label at all
        return jsonify({"error": "Prediction failed to return a valid label."}), 500

# ... (The rest of the routes like /detections and /predicted are unchanged)

@app.route('/detections', methods=['GET'])
def list_detections():
    limit = request.args.get('limit', default=100, type=int)
    rows = fetch_all_detections(limit=limit)
    return jsonify({"detections": rows})

@app.route('/detections/<int:det_id>', methods=['GET'])
def get_detection(det_id):
    conn = get_db_connection()
    try:
        with conn.cursor() as cur:
            sql = "SELECT * FROM detections WHERE id = %s LIMIT 1"
            cur.execute(sql, (det_id,))
            row = cur.fetchone()
    finally:
        conn.close()
    if not row: return jsonify({"error": "Not found"}), 404
    return jsonify(row)

@app.route('/predicted/<path:filename>', methods=['GET'])
def serve_predicted(filename):
    return send_from_directory(PREDICTED_DIR, filename, as_attachment=False)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)