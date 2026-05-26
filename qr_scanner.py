import cv2
import numpy as np

def extract_url_from_qr(image_stream):
    """
    Membaca gambar dari stream dan mengekstrak data (URL) dari QR Code.
    """
    try:
        # Convert stream to numpy array
        file_bytes = np.frombuffer(image_stream.read(), np.uint8)
        img = cv2.imdecode(file_bytes, cv2.IMREAD_COLOR)
        
        if img is None:
            return None

        # Gunakan QRCodeDetector bawaan OpenCV
        detector = cv2.QRCodeDetector()
        data, bbox, straight_qrcode = detector.detectAndDecode(img)
        
        if data:
            return data
        
        # Coba menggunakan wechat qr detector (jika ada model yang terinstall, jika tidak fallback)
        # Tapi untuk simpelnya cukup detector biasa
        return None
    except Exception as e:
        print(f"Error scanning QR: {e}")
        return None
