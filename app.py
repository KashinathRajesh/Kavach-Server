from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import os
from database import DB, Alert
from utils import allowed_filename
from werkzeug.utils import secure_filename
import sys
import json
import base64
from crypto_utils import chacha_decrypt_text, chacha_decrypt_bytes

app = Flask(__name__)
CORS(app)

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///kavach.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024 

DB.init_app(app)

UPLOAD_DIR = os.path.join(os.getcwd(), 'uploads')
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.route('/api/alerts', methods=['POST'])
def alerts():
    try:
        files = request.files
        encrypted_payload_b64 = request.form.get('encrypted_payload')

        if not encrypted_payload_b64:
            return jsonify({'status': 'error', 'message': 'Missing encrypted payload'}), 400

        encrypted_payload = base64.b64decode(encrypted_payload_b64)

        print("\n" + "*"*50)
        print(" [SECURITY CHECK] RAW ENCRYPTED PAYLOAD (First 50 bytes):")
        print(f" {encrypted_payload[:50]}") 
        print("*"*50 + "\n")

        decrypted_json = chacha_decrypt_text(encrypted_payload)

        data = json.loads(decrypted_json)

        print("\n" + "="*50)
        print(" [SERVER LOG] RECEIVED NEW POST REQUEST")
        print("="*50)
        print(f" Device ID:      {data.get('device_id')}")
        print(f" Timestamp:      {data.get('timestamp')}")
        print(f" Alert Type:     {data.get('alert_type')}")
        
        rec_loc = data.get('location') or data.get('gps_location')
        print(f" GPS Location:   {rec_loc}") 
        
        print(f" Battery %:      {data.get('battery_percentage')}")
        
        print(f" Call Status:    {data.get('call_placed_status')}")
        print(f" SMS Status:     {data.get('guardian_sms_status')}")
        print(f" Files Received: {list(files.keys())}")
        print("="*50 + "\n")
        sys.stdout.flush()

        device_id = data.get('device_id')
        if not device_id:
            print(" [ERROR] device_id missing")
            return jsonify({'status':'error', 'message':'device_id is required'}), 400

        saved_filenames = []
        
        for name in files:
            f = files[name]
            if f and allowed_filename(f.filename):
                filename = secure_filename(f.filename)
                file_bytes = f.read()
                
                if filename.endswith('.enc'):
                    try:
                        decrypted_bytes = chacha_decrypt_bytes(file_bytes)
                        filename = filename[:-4] 
                        save_path = os.path.join(UPLOAD_DIR, filename)
                        with open(save_path, 'wb') as out_f:
                            out_f.write(decrypted_bytes)
                        print(f" [SERVER LOG] Decrypted and saved file: {filename}")
                        saved_filenames.append(filename)
                    except Exception as e:
                        print(f" [DECRYPTION ERROR] Failed to decrypt {filename}: {str(e)}")
                else:
                    save_path = os.path.join(UPLOAD_DIR, filename)
                    with open(save_path, 'wb') as out_f:
                        out_f.write(file_bytes)
                    print(f" [SERVER LOG] Saved file: {filename}")
                    saved_filenames.append(filename)
        
        location_data = data.get('location')
        if not location_data:
            location_data = data.get('gps_location')

        new_alert = Alert(
            device_id=device_id,
            alert_type=data.get('alert_type', 'UNKNOWN'),
            call_placed_status=str(data.get('call_placed_status', 'false')).lower() == 'true',
            guardian_sms_status=str(data.get('guardian_sms_status', 'false')).lower() == 'true',
            location_sms_status=str(data.get('location_sms_status', 'false')).lower() == 'true',
            gps_location=location_data,
            battery_percentage=data.get('battery_percentage'),
            uploaded_files=','.join(saved_filenames)
        )
        
        DB.session.add(new_alert)
        DB.session.commit()
        
        print(f" [SERVER LOG] Alert saved to DB with ID: {new_alert.id}")
        return jsonify({'status':'ok', 'saved': saved_filenames, 'alert_id': new_alert.id}), 201

    except Exception as e:
        print(f" [SERVER ERROR] {str(e)}")
        DB.session.rollback()
        return jsonify({'status':'error', 'message': str(e)}), 500

@app.route('/uploads/<path:filename>')
def uploaded_file(filename):
    return send_from_directory(UPLOAD_DIR, filename)

if __name__ == '__main__':
    with app.app_context():
        DB.create_all() 
    app.run(host='0.0.0.0', port=8080, debug=True)