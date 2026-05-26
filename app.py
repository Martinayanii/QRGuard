from flask import Flask, request, jsonify, render_template
import os
import csv
from datetime import datetime
from utils.qr_scanner import extract_url_from_qr
from utils.rule_engine import analyze_url

app = Flask(__name__)
# Maximum file upload size: 5MB
app.config['MAX_CONTENT_LENGTH'] = 5 * 1024 * 1024 

@app.route('/')
def index():
    return render_template('index.html')

def log_scan_result(result, user_id):
    """Menyimpan hasil analisis ke file log lokal (CSV) dengan UUID"""
    file_exists = os.path.isfile('scan_history.csv')
    try:
        with open('scan_history.csv', mode='a', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(['Timestamp', 'User_ID', 'URL', 'Status', 'Jumlah Indikator', 'Detail Alasan'])
            
            reasons_str = " | ".join(result.get('reasons', []))
            writer.writerow([
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                user_id,
                result.get('url', ''),
                result.get('severity', ''),
                result.get('score', 0),
                reasons_str
            ])
    except Exception as e:
        print(f"Gagal menulis ke log: {e}")

@app.route('/api/scan', methods=['POST'])
def scan_qr():
    """Endpoint lama: menerima upload gambar lalu ekstrak & analisis QR."""
    if 'file' not in request.files:
        return jsonify({'error': 'Tidak ada file gambar yang diunggah.'}), 400
        
    file = request.files['file']
    user_id = request.form.get('anonymous_user_id', 'anon_unknown')
    
    if file.filename == '':
        return jsonify({'error': 'File tidak valid atau belum dipilih.'}), 400
        
    url = extract_url_from_qr(file)
    if not url:
        return jsonify({'error': 'Tidak dapat mendeteksi QR Code dari gambar. Pastikan gambar jelas.'}), 400
        
    result = analyze_url(url)
    log_scan_result(result, user_id)
    return jsonify(result)

@app.route('/api/analyze', methods=['POST'])
def analyze():
    """Endpoint baru: menerima URL string (hasil dekode jsQR di browser) lalu analisis."""
    data = request.get_json()
    if not data or 'url' not in data or not data['url'].strip():
        return jsonify({'error': 'URL tidak valid atau kosong.'}), 400
    
    url = data['url'].strip()
    user_id = data.get('anonymous_user_id', 'anon_unknown')
    result = analyze_url(url)
    log_scan_result(result, user_id)
    return jsonify(result)

@app.route('/api/logs', methods=['GET'])
def get_logs():
    """Mengembalikan daftar log dari scan_log.csv dalam format JSON"""
    user_id = request.args.get('user_id')
    if not user_id:
        return jsonify([])

    logs = []
    if os.path.isfile('scan_history.csv'):
        try:
            with open('scan_history.csv', mode='r', encoding='utf-8') as f:
                reader = csv.DictReader(f)
                for row in reader:
                    if row.get('User_ID') == user_id:
                        logs.append({
                            'timestamp': row.get('Timestamp', ''),
                            'url': row.get('URL', ''),
                            'status': row.get('Status', ''),
                            'score': int(row.get('Jumlah Indikator', 0)) if str(row.get('Jumlah Indikator', '')).isdigit() else 0,
                            'reasons': [r.strip() for r in row.get('Detail Alasan', '').split('|') if r.strip()]
                        })
            # Urutkan dari yang terbaru ke terlama
            logs.reverse()
        except Exception as e:
            return jsonify({'error': f"Gagal membaca log: {str(e)}"}), 500
    return jsonify(logs)

@app.route('/api/logs', methods=['DELETE'])
def delete_logs():
    """Menghapus riwayat scan secara spesifik atau keseluruhan milik user anonim."""
    data = request.get_json()
    if not data or 'user_id' not in data:
        return jsonify({'error': 'User ID is required'}), 400
        
    user_id = data['user_id']
    timestamp = data.get('timestamp') # Opsional, jika ada berarti hapus 1 item saja
    
    if not os.path.isfile('scan_history.csv'):
        return jsonify({'success': True})
        
    try:
        updated_rows = []
        with open('scan_history.csv', mode='r', encoding='utf-8') as f:
            reader = csv.reader(f)
            header = next(reader, None)
            if header:
                updated_rows.append(header)
                for row in reader:
                    if len(row) >= 6:
                        row_ts = row[0]
                        row_user = row[1]
                        
                        if row_user == user_id:
                            if timestamp:
                                if row_ts == timestamp:
                                    continue # Hapus item ini (jangan tambahkan ke updated_rows)
                            else:
                                continue # Hapus semua item milik user ini
                    updated_rows.append(row)
                    
        with open('scan_history.csv', mode='w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerows(updated_rows)
            
        return jsonify({'success': True})
    except Exception as e:
        return jsonify({'error': f"Gagal menghapus log: {str(e)}"}), 500

if __name__ == '__main__':
    import socket
    
    def get_ip():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            # doesn't even have to be reachable
            s.connect(('10.255.255.255', 1))
            IP = s.getsockname()[0]
        except Exception:
            IP = '127.0.0.1'
        finally:
            s.close()
        return IP

    local_ip = get_ip()
    print(f"\n{'='*55}")
    print(f"  QuishShield IDS - Server Berjalan (HTTPS)")
    print(f"{'='*55}")
    print(f"  Akses dari Laptop : https://127.0.0.1:5000")
    print(f"  Akses dari HP     : https://{local_ip}:5000")
    print(f"  CATATAN: Pastikan HP & Laptop di WiFi yang SAMA")
    print(f"           Jika di terminal muncul IP salah, gunakan: https://192.168.18.225:5000")
    print(f"{'='*55}\n")
    app.run(debug=True, host='0.0.0.0', port=5000, ssl_context='adhoc')
